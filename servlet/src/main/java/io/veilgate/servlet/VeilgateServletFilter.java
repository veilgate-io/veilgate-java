package io.veilgate.servlet;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import io.veilgate.config.PathGlobs;
import io.veilgate.config.VeilgateProperties;
import io.veilgate.config.VeilgateTokenProvider;
import io.veilgate.crypto.Envelope;
import io.veilgate.crypto.Channels;
import io.veilgate.crypto.HybridKem;
import io.veilgate.crypto.KeySchedule;
import io.veilgate.crypto.Records;
import io.veilgate.crypto.Suite;
import io.veilgate.session.HandshakeLimiter;
import io.veilgate.session.InMemorySyncSessionStore;
import io.veilgate.session.SessionData;
import io.veilgate.session.SyncSessionStore;
import io.veilgate.session.TokenGenerations;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * The server half of the Veilgate protocol for Jakarta Servlet containers (Servlet 6: Tomcat 10.1+,
 * Jetty 12, Undertow) and therefore for Spring MVC.
 *
 * <p>{@code POST {base}{open}} negotiates a suite and encapsulates to the client's public key.
 * {@code POST {base}{call}} opens the request record, <b>restores the original method, path, headers
 * and body</b> and lets the request continue, so servlets, filters and controllers see an ordinary
 * plaintext request. Whatever they write is buffered and sent back as one sealed record.
 *
 * <p>Two ways to continue:
 * <ul>
 * <li>default: the rest of the filter chain runs with the restored request. Right when one servlet
 * mapped to {@code /} serves the application (Spring MVC's DispatcherServlet);</li>
 * <li>{@code veilgate.servlet.forward=true} (init-param {@code forward}): the restored request is
 * forwarded through a {@link RequestDispatcher}, so the container maps it to the right servlet again.
 * Filters that should see it must then be mapped for the FORWARD dispatcher type.</li>
 * </ul>
 *
 * <p>Map the filter for the REQUEST and ASYNC dispatcher types with async support enabled. The Spring
 * Boot auto-configuration does that; for {@code web.xml} see the README.
 */
public class VeilgateServletFilter implements Filter {

    /** Default name of the session header; the actual name is {@code veilgate.session-header}. */
    public static final String SESSION_HEADER = "X-PQ-Session";
    /** Request attribute that carries the sealing response across an asynchronous re-dispatch. */
    static final String SEALING_ATTRIBUTE = VeilgateServletFilter.class.getName() + ".sealing";

    private static final System.Logger LOG = System.getLogger(VeilgateServletFilter.class.getName());
    private static final int VERSION = 2;
    private static final int SID_BYTES = 16;
    private static final int MAX_HELLO_BYTES = 16 * 1024;
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");
    static final ObjectMapper JSON = new ObjectMapper();
    /** Refuses trailing content, so that "12 apples" is text and not the number 12. */
    private static final ObjectMapper STRICT = new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private record State(VeilgateProperties props, SyncSessionStore store, VeilgateTokenProvider tokens, HybridKem kem,
            String openPath, String callPath, String wsPath, List<Suite> allowed, PathGlobs protectedPaths,
            HandshakeLimiter handshakes, Set<String> outerHeaders, String relaySecret, PathGlobs compress) {}

    private final SecureRandom random = new SecureRandom();
    private volatile State state;

    /** For containers that create the filter themselves ({@code web.xml}); configured by {@link #init(FilterConfig)}. */
    public VeilgateServletFilter() {}

    public VeilgateServletFilter(VeilgateProperties props, SyncSessionStore store, VeilgateTokenProvider tokens, HybridKem kem) {
        this.state = newState(props, store, tokens, kem);
    }

    private static State newState(VeilgateProperties props, SyncSessionStore store, VeilgateTokenProvider tokens, HybridKem kem) {
        String base = props.getBasePath().replaceAll("/+$", "");
        List<Suite> allowed = Suite.atLeast(props.getMinLevel());
        if (props.isEnabled() && allowed.isEmpty()) {
            throw new IllegalArgumentException("veilgate.min-level " + props.getMinLevel() + " excludes every suite (use 3 or 5)");
        }
        Set<String> outer = props.getOuterHeaders() == null ? Set.of()
                : props.getOuterHeaders().stream().map(h -> h.toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
        return new State(props, store, tokens, kem, base + segment(props.getOpenPath()), base + segment(props.getCallPath()),
                base + segment(props.getWsPath()), allowed, new PathGlobs(props.getProtectedPaths()),
                new HandshakeLimiter(props.getHandshakeLimit().getMax(), props.getHandshakeLimit().getWindow()), outer,
                relaySecret(), new PathGlobs(props.getCompress() == null ? List.of() : props.getCompress()));
    }

    /** Marks the WebSocket relay's own loopback requests; never leaves this process and the loopback connection. */
    private static String relaySecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Normalise a configured path segment to a single leading slash and no trailing slash, so {@code base + segment} is clean. */
    private static String segment(String value) {
        String s = value == null ? "" : value.trim();
        s = s.replaceAll("^/+", "").replaceAll("/+$", "");
        return "/" + s;
    }

    /**
     * Reads the settings from init-params when the filter was created with the no-arg constructor:
     * {@code token} or {@code token-env}, {@code enabled}, {@code base-path}, {@code min-level},
     * {@code protected-paths}, {@code forward}, {@code allowed-origins}, {@code max-body-size},
     * {@code previous-tokens}, {@code pad}, {@code outer-headers} ({@code -} for none), {@code handshake-limit},
     * {@code session-header}, {@code error-codes}, {@code inherit-headers}, {@code compress}.
     * Sessions are kept in memory.
     */
    @Override
    public void init(FilterConfig config) throws ServletException {
        if (state == null) configure(config);
        State s = state;
        if (!s.props.isEnabled() || !s.props.getWs().isEnabled()) return;
        // WebSockets through the tunnel, when the container has Jakarta WebSocket support.
        try {
            VeilgateWebSocketEndpoint.register(config.getServletContext(),
                    new VeilgateWebSocketEndpoint.Settings(s.props, s.store, s.wsPath, s.relaySecret));
        } catch (LinkageError e) {
            LOG.log(System.Logger.Level.DEBUG, "Veilgate: no Jakarta WebSocket API on the class path; {0} is not served", s.wsPath);
        } catch (Exception e) {
            LOG.log(System.Logger.Level.WARNING, "Veilgate: the WebSocket endpoint " + s.wsPath + " could not be registered", e);
        }
    }

    private void configure(FilterConfig config) throws ServletException {
        VeilgateProperties props = new VeilgateProperties();
        try {
            String v;
            if ((v = param(config, "enabled")) != null) props.setEnabled(Boolean.parseBoolean(v));
            if ((v = param(config, "base-path")) != null) props.setBasePath(v);
            if ((v = param(config, "min-level")) != null) props.setMinLevel(Integer.parseInt(v));
            if ((v = param(config, "protected-paths")) != null) props.setProtectedPaths(list(v));
            if ((v = param(config, "forward")) != null) props.getServlet().setForward(Boolean.parseBoolean(v));
            if ((v = param(config, "allowed-origins")) != null) props.getCors().setAllowedOrigins(list(v));
            if ((v = param(config, "max-body-size")) != null) props.setMaxBodySize(Integer.parseInt(v));
            if ((v = param(config, "previous-tokens")) != null) props.setPreviousTokens(list(v));
            if ((v = param(config, "pad")) != null) props.setPad(Integer.parseInt(v));
            if ((v = param(config, "outer-headers")) != null) props.setOuterHeaders(v.equals("-") ? List.of() : list(v));
            if ((v = param(config, "session-header")) != null) props.setSessionHeader(v.equals("-") ? "" : v);
            if ((v = param(config, "error-codes")) != null) props.setErrorCodes(Boolean.parseBoolean(v));
            if ((v = param(config, "inherit-headers")) != null) props.setInheritHeaders(Boolean.parseBoolean(v));
            if ((v = param(config, "compress")) != null) props.setCompress(list(v));
            if ((v = param(config, "handshake-limit")) != null) props.getHandshakeLimit().setMax(Integer.parseInt(v));
            String token = param(config, "token");
            String env = param(config, "token-env");
            if (token == null && env != null) {
                token = System.getenv(env);
                if (token != null && token.isBlank()) token = null;
            }
            if (token == null && props.isEnabled()) {
                throw new ServletException("Veilgate: no token. Set the init-param 'token', or 'token-env' naming an "
                        + "environment variable that holds it" + (env == null ? "" : " (" + env + " is not set)")
                        + ", or switch the filter off with enabled=false.");
            }
            props.setToken(token);
            final String fixed = token;
            state = newState(props, new InMemorySyncSessionStore(System::currentTimeMillis, props.getMaxLifetime(), props.getMaxPending()),
                    () -> fixed, new HybridKem(new SecureRandom()));
        } catch (IllegalArgumentException e) {
            throw new ServletException("Veilgate: invalid filter configuration: " + e.getMessage(), e);
        }
    }

    private static String param(FilterConfig config, String name) {
        String v = config.getInitParameter(name);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static List<String> list(String value) {
        return Arrays.stream(value.split("[,\\s]+")).filter(s -> !s.isEmpty()).toList();
    }

    @Override
    public void doFilter(ServletRequest req, ServletResponse res, FilterChain chain) throws IOException, ServletException {
        State s = state;
        if (s == null || !s.props.isEnabled()
                || !(req instanceof HttpServletRequest request) || !(res instanceof HttpServletResponse response)) {
            chain.doFilter(req, res);
            return;
        }
        if (request.getDispatcherType() != DispatcherType.REQUEST) {
            // An asynchronous handler finished and the container dispatched again: let it write, then seal.
            if (request.getDispatcherType() == DispatcherType.ASYNC
                    && request.getAttribute(SEALING_ATTRIBUTE) instanceof SealingResponse sealing) {
                proceed(request, sealing, () -> chain.doFilter(request, response));
            } else {
                chain.doFilter(request, response);   // FORWARD, INCLUDE, ERROR: internal, never a client's plaintext hit
            }
            return;
        }
        String context = request.getContextPath();
        String uri = request.getRequestURI();
        String path = uri.startsWith(context) ? uri.substring(context.length()) : uri;
        boolean hello = path.equals(s.openPath);
        if (hello || path.equals(s.callPath)) {
            applyCors(s, request, response);
            String method = request.getMethod();
            if ("OPTIONS".equals(method)) { preflight(response, s.props.getSessionHeader()); return; }
            if (!"POST".equals(method)) { error(s, response, 405, "method_not_allowed"); return; }
            if (hello) hello(s, request, response); else call(s, request, response, chain);
            return;
        }
        if (path.equals(s.wsPath) && "websocket".equalsIgnoreCase(request.getHeader("Upgrade"))) {
            String client = clientKey(request);
            if (locked(s, client)) { error(s, response, 429, "locked"); return; }
            String local = (request.isSecure() ? "wss" : "ws") + "://127.0.0.1:" + request.getLocalPort() + context;
            chain.doFilter(new InternalHeaders(request, java.util.Map.of(
                    VeilgateWebSocketEndpoint.CLIENT_HEADER, client, VeilgateWebSocketEndpoint.LOCAL_HEADER, local)), response);
            return;
        }
        // The relay's own loopback request for the application's WebSocket: it came through the tunnel.
        String relay = request.getHeader(VeilgateWebSocketEndpoint.RELAY_HEADER);
        HttpServletRequest plain = relay == null ? request : new InternalHeaders(request, java.util.Map.of());
        if (relay != null && java.security.MessageDigest.isEqual(relay.getBytes(StandardCharsets.UTF_8),
                s.relaySecret.getBytes(StandardCharsets.UTF_8))) {
            chain.doFilter(plain, response);
            return;
        }
        // Sensitive endpoints may be declared tunnel-only: refuse them in plaintext. Checked against the
        // raw path and against the path the container decoded and normalised.
        String decoded = request.getServletPath() + (request.getPathInfo() == null ? "" : request.getPathInfo());
        if (s.protectedPaths.matches(path) || s.protectedPaths.matches(decoded)) {
            bare(response, 403);   // no body: nothing says why
            return;
        }
        chain.doFilter(plain, response);
    }

    /** Hides the internal headers a client may have sent and adds the ones set here. */
    private static final class InternalHeaders extends jakarta.servlet.http.HttpServletRequestWrapper {
        private static final Set<String> INTERNAL = Set.of(VeilgateWebSocketEndpoint.CLIENT_HEADER,
                VeilgateWebSocketEndpoint.LOCAL_HEADER, VeilgateWebSocketEndpoint.RELAY_HEADER);
        private final java.util.Map<String, String> added;

        InternalHeaders(HttpServletRequest request, java.util.Map<String, String> added) {
            super(request);
            this.added = added;
        }

        @Override
        public String getHeader(String name) {
            String lower = name.toLowerCase(Locale.ROOT);
            return INTERNAL.contains(lower) ? added.get(lower) : super.getHeader(name);
        }

        @Override
        public java.util.Enumeration<String> getHeaders(String name) {
            String lower = name.toLowerCase(Locale.ROOT);
            if (!INTERNAL.contains(lower)) return super.getHeaders(name);
            return java.util.Collections.enumeration(added.containsKey(lower) ? List.of(added.get(lower)) : List.<String>of());
        }

        @Override
        public java.util.Enumeration<String> getHeaderNames() {
            List<String> names = new ArrayList<>(added.keySet());
            java.util.Enumeration<String> all = super.getHeaderNames();
            while (all != null && all.hasMoreElements()) {
                String name = all.nextElement();
                if (!INTERNAL.contains(name.toLowerCase(Locale.ROOT))) names.add(name);
            }
            return java.util.Collections.enumeration(names);
        }
    }

    // ---------------------------------------------------------------- open (handshake)

    private void hello(State s, HttpServletRequest request, HttpServletResponse response) throws IOException {
        String client = clientKey(request);
        if (locked(s, client)) { error(s, response, 429, "locked"); return; }
        if (!s.handshakes.allow(client)) { error(s, response, 429, "rate_limited"); return; }
        byte[] body = readBody(request, MAX_HELLO_BYTES);
        if (body == null) { error(s, response, 413, "too_large"); return; }
        if (body.length < Envelope.MIN_LENGTH) { error(s, response, 400, "bad_request"); return; }
        VeilgateProperties.Fields fields = s.props.getFields();
        // The envelope opens only with a token this server accepts; which one tells us the client's token.
        String token = null;
        Envelope.Keys envelope = null;
        byte[] opened = null;
        for (String candidate : TokenGenerations.tokens(s.tokens, s.props)) {
            Envelope.Keys keys = Envelope.keys(candidate);
            try {
                opened = Envelope.open(keys.c2s(), Envelope.requestAad(), body);
                token = candidate;
                envelope = keys;
                break;
            } catch (GeneralSecurityException e) {
                // not sealed with this token: try the next one
            }
        }
        if (token == null) {
            s.store.recordFailure(client, s.props.getLockout().getDuration());
            error(s, response, 401, "unauthorized");
            return;
        }
        JsonNode req;
        try { req = JSON.readTree(opened); } catch (IOException e) { req = null; }
        if (req == null || req.path(fields.getV()).asInt(-1) != VERSION || !req.path(fields.getSuites()).isArray()) { error(s, response, 400, "bad_request"); return; }
        List<String> offered = new ArrayList<>();
        req.path(fields.getSuites()).forEach(n -> offered.add(n.asText()));
        // The client's most-preferred suite that meets our minimum level.
        Optional<Suite> pick = offered.stream().map(Suite::byId).flatMap(Optional::stream).filter(s.allowed::contains).findFirst();
        // The client sent the public key of its FIRST preference; if we chose another suite it must resend.
        if (pick.isEmpty() || !pick.get().id().equals(offered.get(0))) {
            Suite wanted = pick.orElse(s.allowed.get(0));
            ObjectNode body426 = JSON.createObjectNode();
            body426.put("error", "suite_required").put(fields.getSuite(), wanted.id());
            writeSealed(s, response, 426, envelope, body, body426);
            return;
        }
        Suite suite = pick.get();
        byte[] pk;
        HybridKem.Encapsulation enc;
        try {
            pk = Base64.getDecoder().decode(req.path(fields.getPk()).asText(""));
            enc = s.kem.encapsulate(suite, pk);
        } catch (IllegalArgumentException e) {
            error(s, response, 400, "bad_request");
            return;
        }
        byte[] sidBytes = new byte[16];
        random.nextBytes(sidBytes);
        String sid = Base64.getUrlEncoder().withoutPadding().encodeToString(sidBytes);
        // The envelope has shown which token the client holds: one key set, derived from that token.
        KeySchedule.Keys keys = KeySchedule.derive(suite, enc.sharedSecret(), token, pk, enc.cipherText());
        s.store.create(sid, new SessionData(suite.id(), keys.c2s(), keys.s2c(), keys.chan(), false), s.props.getPendingTtl());
        ObjectNode res = JSON.createObjectNode();
        res.put(fields.getV(), VERSION).put(fields.getSuite(), suite.id()).put(fields.getSid(), sid)
                .put(fields.getCt(), Base64.getEncoder().encodeToString(enc.cipherText()));
        writeSealed(s, response, 200, envelope, body, res);
    }

    /** Answer a handshake inside the envelope, bound to the request it answers. */
    private static void writeSealed(State s, HttpServletResponse response, int status, Envelope.Keys envelope,
            byte[] request, JsonNode json) throws IOException {
        byte[] sealed = Envelope.seal(envelope.s2c(), Envelope.responseAad(request),
                Channels.padJson(JSON.writeValueAsBytes(json), s.props.getPad()));
        response.setStatus(status);
        response.setContentType("application/octet-stream");
        response.setContentLength(sealed.length);
        response.setHeader("Cache-Control", "no-store");
        response.getOutputStream().write(sealed);
        response.flushBuffer();
    }

    // ---------------------------------------------------------------- /call

    private void call(State s, HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        String client = clientKey(request);
        boolean header = !s.props.getSessionHeader().isEmpty();
        String sid;
        byte[] record;
        if (header) {
            sid = request.getHeader(s.props.getSessionHeader());
            if (sid == null || sid.isEmpty() || sid.length() > 64) { error(s, response, 401, "pq_session"); return; }
            if (locked(s, client)) { error(s, response, 429, "locked"); return; }
            record = readBody(request, s.props.getMaxBodySize() + Records.MIN_LENGTH);
            if (record == null) { error(s, response, 413, "too_large"); return; }
        } else {
            // No session header: the session id is the first 16 bytes of the body, the record follows.
            byte[] body = readBody(request, s.props.getMaxBodySize() + Records.MIN_LENGTH + SID_BYTES);
            if (body == null) { error(s, response, 413, "too_large"); return; }
            if (body.length < SID_BYTES) { error(s, response, 401, "pq_session"); return; }
            sid = Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOfRange(body, 0, SID_BYTES));
            if (locked(s, client)) { error(s, response, 429, "locked"); return; }
            record = Arrays.copyOfRange(body, SID_BYTES, body.length);
        }
        List<Candidate> found = candidates(s, sid);
        if (found.isEmpty()) { error(s, response, 401, "pq_session"); return; }
        if (record.length < Records.MIN_LENGTH) { error(s, response, 400, "bad_request"); return; }
        byte[] plain = null;
        Candidate used = null;
        for (Candidate c : found) {
            try {
                plain = Records.open(c.session().c2s(), Records.requestAad(), record);
                used = c;
                break;
            } catch (GeneralSecurityException e) {
                // not sealed with this key set: try the next token generation
            }
        }
        if (used == null) {
            // Wrong token or tampering. Never-authenticated sessions are burned; count the failure.
            for (Candidate c : found) if (!c.session().authenticated()) s.store.delete(c.key());
            s.store.recordFailure(client, s.props.getLockout().getDuration());
            error(s, response, 401, "unauthorized");
            return;
        }
        // The client has shown which token it holds: the key sets of the other tokens are no longer needed.
        for (Candidate c : found) if (c != used) s.store.delete(c.key());
        long counter = Records.counter(record);
        if (!s.store.acceptCounter(used.key(), counter, s.props.getSeenMax(), s.props.getSessionTtl())) {
            error(s, response, 409, "pq_replay");
            return;
        }
        restore(s, request, response, chain,
                new SealingResponse(response, s.store, used.key(), used.session().s2c(), counter, s.props.getPad(), s.outerHeaders,
                        s.props.isErrorCodes()), plain);
    }

    /** One key set a record of a session may be sealed with, under its store key. */
    record Candidate(String key, SessionData session) {}

    /** The key sets of a session, the current token's first. More than one only during a token rotation. */
    static List<Candidate> candidates(SyncSessionStore store, VeilgateProperties props, String sid) {
        List<Candidate> found = new ArrayList<>(1);
        for (int n = 0, max = TokenGenerations.generations(props); n < max; n++) {
            String key = TokenGenerations.key(sid, n);
            SessionData session = store.find(key);
            if (session != null) found.add(new Candidate(key, session));
        }
        return found;
    }

    private static List<Candidate> candidates(State s, String sid) { return candidates(s.store, s.props, sid); }

    /** Rebuild the plaintext request from {m,p,b,h} and run it with a sealing response. */
    private void restore(State s, HttpServletRequest request, HttpServletResponse response, FilterChain chain,
            SealingResponse sealing, byte[] plain) throws IOException, ServletException {
        JsonNode msg;
        byte[] raw = null;
        try {
            Records.Message message = Records.message(plain);
            raw = message.body();
            msg = JSON.readTree(message.head());
        } catch (IOException | IllegalArgumentException e) {
            msg = null;
        }
        String method = msg == null ? "" : msg.path("m").asText("GET").toUpperCase();
        String target = msg == null ? "" : msg.path("p").asText("");
        if (msg == null || !msg.isObject() || !METHODS.contains(method) || !target.startsWith("/") || target.startsWith("//")) {
            sealing.seal(400, errorBody("bad_request"));
            return;
        }
        boolean forward = s.props.getServlet().isForward();
        TunnelRequest inner;
        try {
            // A raw body (a file, a multipart form) is handed on byte for byte; a JSON value is serialised.
            JsonNode b = msg.get("b");
            byte[] body = raw != null ? raw : b == null || b.isNull() ? null : JSON.writeValueAsBytes(b);
            inner = new TunnelRequest(request, sealing, method, target, msg.path("h"), body, forward,
                    s.props.getSessionHeader(), raw != null, s.props.isInheritHeaders());
            // The client can read a compressed response (z) and this path is declared compressible.
            int q = target.indexOf('?');
            sealing.compress(msg.path("z").asInt(0) == 1 && s.compress.matches(q < 0 ? target : target.substring(0, q)));
        } catch (IllegalArgumentException | JsonProcessingException e) {
            sealing.seal(400, errorBody("bad_request"));
            return;
        }
        request.setAttribute(SEALING_ATTRIBUTE, sealing);
        if (!forward) {
            proceed(inner, sealing, () -> chain.doFilter(inner, sealing));
            return;
        }
        RequestDispatcher dispatcher = request.getRequestDispatcher(inner.dispatchPath());
        if (dispatcher == null) {
            sealing.seal(404, errorBody("Not Found"));
            return;
        }
        proceed(inner, sealing, () -> dispatcher.forward(inner, sealing));
    }

    @FunctionalInterface
    private interface Downstream {
        void run() throws IOException, ServletException;
    }

    /** Run the application; whatever happens, the answer goes back inside the tunnel. */
    private static void proceed(HttpServletRequest request, SealingResponse sealing, Downstream downstream) throws IOException {
        try {
            downstream.run();
        } catch (IOException | ServletException | RuntimeException e) {
            if (sealing.isSealed()) throw e instanceof IOException io ? io : new IOException(e);
            LOG.log(System.Logger.Level.ERROR, "Veilgate: the tunnelled request failed; answering 500 inside the tunnel", e);
            sealing.fail();
            return;
        }
        // An asynchronous handler seals later: on AsyncContext.complete() or on the ASYNC re-dispatch.
        if (!request.isAsyncStarted()) sealing.seal();
    }

    // ---------------------------------------------------------------- helpers

    private static boolean locked(State s, String client) {
        int max = s.props.getLockout().getMaxFailures();
        return max > 0 && s.store.failures(client) >= max;
    }

    private static String clientKey(HttpServletRequest request) {
        String addr = request.getRemoteAddr();
        return addr == null || addr.isEmpty() ? "unknown" : addr;
    }

    /** @return the body, or {@code null} when it is longer than {@code max} bytes */
    private static byte[] readBody(HttpServletRequest request, int max) throws IOException {
        if (request.getContentLengthLong() > max) return null;
        InputStream in = request.getInputStream();
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(Math.max(request.getContentLength(), 512), max));
        byte[] chunk = new byte[8192];
        for (int n; (n = in.read(chunk)) != -1;) {
            if (out.size() + n > max) return null;
            out.write(chunk, 0, n);
        }
        return out.toByteArray();
    }

    /** JSON bodies travel as JSON; anything else as a string. */
    static JsonNode bodyNode(String text) {
        try {
            JsonNode n = STRICT.readTree(text);
            if (n != null && !n.isMissingNode()) return n;
        } catch (IOException ignored) {
            // not JSON
        }
        return TextNode.valueOf(text);
    }

    static byte[] errorBody(String error) {
        return ("{\"error\":" + TextNode.valueOf(error) + "}").getBytes(StandardCharsets.UTF_8);
    }

    /** A plaintext error of the tunnel endpoints: its code, or the bare status when error codes are switched off. */
    private static void error(State s, HttpServletResponse response, int status, String code) throws IOException {
        if (s.props.isErrorCodes()) writeJson(response, status, JSON.createObjectNode().put("error", code));
        else bare(response, status);
    }

    static void bare(HttpServletResponse response, int status) throws IOException {
        response.setStatus(status);
        response.setContentLength(0);
        response.setHeader("Cache-Control", "no-store");
        response.flushBuffer();
    }

    static void writeJson(HttpServletResponse response, int status, JsonNode body) throws IOException {
        byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
        response.setStatus(status);
        response.setContentType("application/json");
        response.setContentLength(bytes.length);
        response.setHeader("Cache-Control", "no-store");
        response.getOutputStream().write(bytes);
        response.flushBuffer();
    }

    private static void applyCors(State s, HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        List<String> origins = s.props.getCors().getAllowedOrigins();
        if (origin == null || origins.isEmpty()) return;
        boolean any = origins.contains("*");
        if (!any && !origins.contains(origin)) return;
        boolean credentials = s.props.getCors().isAllowCredentials();
        response.setHeader("Access-Control-Allow-Origin", any && !credentials ? "*" : origin);
        response.addHeader("Vary", "Origin");
        if (credentials) response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    private static void preflight(HttpServletResponse response, String sessionHeader) {
        response.setHeader("Access-Control-Allow-Methods", "POST");
        response.setHeader("Access-Control-Allow-Headers", sessionHeader.isEmpty() ? "Content-Type" : "Content-Type, " + sessionHeader);
        response.setHeader("Access-Control-Max-Age", "600");
        response.setStatus(204);
    }
}
