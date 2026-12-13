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
import java.util.Optional;
import java.util.Set;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import io.veilgate.config.PathGlobs;
import io.veilgate.config.VeilgateProperties;
import io.veilgate.config.VeilgateTokenProvider;
import io.veilgate.crypto.HybridKem;
import io.veilgate.crypto.KeySchedule;
import io.veilgate.crypto.Records;
import io.veilgate.crypto.Suite;
import io.veilgate.session.InMemorySyncSessionStore;
import io.veilgate.session.SessionData;
import io.veilgate.session.SyncSessionStore;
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
 * <p>{@code POST {base}/hello} negotiates a suite and encapsulates to the client's public key.
 * {@code POST {base}/call} opens the request record, <b>restores the original method, path, headers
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

    public static final String SESSION_HEADER = "X-PQ-Session";
    /** Request attribute that carries the sealing response across an asynchronous re-dispatch. */
    static final String SEALING_ATTRIBUTE = VeilgateServletFilter.class.getName() + ".sealing";

    private static final System.Logger LOG = System.getLogger(VeilgateServletFilter.class.getName());
    private static final int VERSION = 1;
    private static final int MAX_HELLO_BYTES = 16 * 1024;
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");
    static final ObjectMapper JSON = new ObjectMapper();
    /** Refuses trailing content, so that "12 apples" is text and not the number 12. */
    private static final ObjectMapper STRICT = new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private record State(VeilgateProperties props, SyncSessionStore store, VeilgateTokenProvider tokens, HybridKem kem,
            String helloPath, String callPath, List<Suite> allowed, PathGlobs protectedPaths) {}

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
        return new State(props, store, tokens, kem, base + "/hello", base + "/call", allowed, new PathGlobs(props.getProtectedPaths()));
    }

    /**
     * Reads the settings from init-params when the filter was created with the no-arg constructor:
     * {@code token} or {@code token-env}, {@code enabled}, {@code base-path}, {@code min-level},
     * {@code protected-paths}, {@code forward}, {@code allowed-origins}, {@code max-body-size}.
     * Sessions are kept in memory.
     */
    @Override
    public void init(FilterConfig config) throws ServletException {
        if (state != null) return;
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
            state = newState(props, new InMemorySyncSessionStore(), () -> fixed, new HybridKem(new SecureRandom()));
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
        boolean hello = path.equals(s.helloPath);
        if (hello || path.equals(s.callPath)) {
            applyCors(s, request, response);
            String method = request.getMethod();
            if ("OPTIONS".equals(method)) { preflight(response); return; }
            if (!"POST".equals(method)) { error(response, 405, "method_not_allowed"); return; }
            if (hello) hello(s, request, response); else call(s, request, response, chain);
            return;
        }
        // Sensitive endpoints may be declared tunnel-only: refuse them in plaintext. Checked against the
        // raw path and against the path the container decoded and normalised.
        String decoded = request.getServletPath() + (request.getPathInfo() == null ? "" : request.getPathInfo());
        if (s.protectedPaths.matches(path) || s.protectedPaths.matches(decoded)) {
            error(response, 403, "tunnel_required");
            return;
        }
        chain.doFilter(request, response);
    }

    // ---------------------------------------------------------------- /hello

    private void hello(State s, HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (locked(s, clientKey(request))) { error(response, 429, "locked"); return; }
        byte[] body = readBody(request, MAX_HELLO_BYTES);
        if (body == null) { error(response, 413, "too_large"); return; }
        JsonNode req;
        try { req = JSON.readTree(body); } catch (IOException e) { req = null; }
        if (req == null || req.path("v").asInt(-1) != VERSION || !req.path("suites").isArray()) { error(response, 400, "bad_request"); return; }
        List<String> offered = new ArrayList<>();
        req.path("suites").forEach(n -> offered.add(n.asText()));
        // The client's most-preferred suite that meets our minimum level.
        Optional<Suite> pick = offered.stream().map(Suite::byId).flatMap(Optional::stream).filter(s.allowed::contains).findFirst();
        // The client sent the public key of its FIRST preference; if we chose another suite it must resend.
        if (pick.isEmpty() || !pick.get().id().equals(offered.get(0))) {
            Suite wanted = pick.orElse(s.allowed.get(0));
            ObjectNode body426 = JSON.createObjectNode();
            body426.put("error", "suite_required").put("suite", wanted.id());
            writeJson(response, 426, body426);
            return;
        }
        Suite suite = pick.get();
        byte[] pk;
        HybridKem.Encapsulation enc;
        try {
            pk = Base64.getDecoder().decode(req.path("pk").asText(""));
            enc = s.kem.encapsulate(suite, pk);
        } catch (IllegalArgumentException e) {
            error(response, 400, "bad_request");
            return;
        }
        KeySchedule.Keys keys = KeySchedule.derive(suite, enc.sharedSecret(), s.tokens.token(), pk, enc.cipherText());
        byte[] sidBytes = new byte[16];
        random.nextBytes(sidBytes);
        String sid = Base64.getUrlEncoder().withoutPadding().encodeToString(sidBytes);
        s.store.create(sid, new SessionData(suite.id(), keys.c2s(), keys.s2c(), keys.chan(), false), s.props.getPendingTtl());
        ObjectNode res = JSON.createObjectNode();
        res.put("v", VERSION).put("suite", suite.id()).put("sid", sid).put("ct", Base64.getEncoder().encodeToString(enc.cipherText()));
        writeJson(response, 200, res);
    }

    // ---------------------------------------------------------------- /call

    private void call(State s, HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        String sid = request.getHeader(SESSION_HEADER);
        if (sid == null || sid.isEmpty() || sid.length() > 64) { error(response, 401, "pq_session"); return; }
        String client = clientKey(request);
        if (locked(s, client)) { error(response, 429, "locked"); return; }
        byte[] record = readBody(request, s.props.getMaxBodySize() + Records.MIN_LENGTH);
        if (record == null) { error(response, 413, "too_large"); return; }
        SessionData session = s.store.find(sid);
        if (session == null) { error(response, 401, "pq_session"); return; }
        if (record.length < Records.MIN_LENGTH) { error(response, 400, "bad_request"); return; }
        byte[] plain;
        try {
            plain = Records.open(session.c2s(), Records.requestAad(), record);
        } catch (GeneralSecurityException e) {
            // Wrong token or tampering. A never-authenticated session is burned; count the failure.
            if (!session.authenticated()) s.store.delete(sid);
            s.store.recordFailure(client, s.props.getLockout().getDuration());
            error(response, 401, "unauthorized");
            return;
        }
        long counter = Records.counter(record);
        if (!s.store.acceptCounter(sid, counter, s.props.getSeenMax(), s.props.getSessionTtl())) {
            error(response, 409, "pq_replay");
            return;
        }
        restore(s, request, response, chain, new SealingResponse(response, s.store, sid, session.s2c(), counter), plain);
    }

    /** Rebuild the plaintext request from {m,p,b,h} and run it with a sealing response. */
    private void restore(State s, HttpServletRequest request, HttpServletResponse response, FilterChain chain,
            SealingResponse sealing, byte[] plain) throws IOException, ServletException {
        JsonNode msg;
        try { msg = JSON.readTree(plain); } catch (IOException e) { msg = null; }
        String method = msg == null ? "" : msg.path("m").asText("GET").toUpperCase();
        String target = msg == null ? "" : msg.path("p").asText("");
        if (msg == null || !msg.isObject() || !METHODS.contains(method) || !target.startsWith("/") || target.startsWith("//")) {
            sealing.seal(400, errorBody("bad_request"));
            return;
        }
        boolean forward = s.props.getServlet().isForward();
        TunnelRequest inner;
        try {
            JsonNode b = msg.get("b");
            byte[] body = b == null || b.isNull() ? null : JSON.writeValueAsBytes(b);
            inner = new TunnelRequest(request, sealing, method, target, msg.path("h"), body, forward);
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

    private static void error(HttpServletResponse response, int status, String code) throws IOException {
        writeJson(response, status, JSON.createObjectNode().put("error", code));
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

    private static void preflight(HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Methods", "POST");
        response.setHeader("Access-Control-Allow-Headers", "Content-Type, " + SESSION_HEADER);
        response.setHeader("Access-Control-Max-Age", "600");
        response.setStatus(204);
    }
}
