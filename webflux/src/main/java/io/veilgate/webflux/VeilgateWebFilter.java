package io.veilgate.webflux;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

import org.reactivestreams.Publisher;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DataBufferLimitException;
import org.springframework.core.io.buffer.DataBufferUtils;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.server.PathContainer;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpRequestDecorator;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

import io.veilgate.config.VeilgateProperties;
import io.veilgate.config.VeilgateTokenProvider;
import io.veilgate.crypto.Channels;
import io.veilgate.crypto.Envelope;
import io.veilgate.crypto.HybridKem;
import io.veilgate.crypto.KeySchedule;
import io.veilgate.crypto.Records;
import io.veilgate.crypto.Suite;
import io.veilgate.session.HandshakeLimiter;
import io.veilgate.session.SessionData;
import io.veilgate.session.TokenGenerations;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * The gateway half of the Veilgate protocol (SPEC.md §4–§7).
 *
 * <p>{@code POST {base}{open}} negotiates a suite and encapsulates to the client's public key.
 * {@code POST {base}{call}} opens the request record, <b>restores the original method, path, headers
 * and body</b>, and lets the request continue down the normal chain — route matching, filters and
 * downstream services see an ordinary plaintext request. The response is buffered and sealed on the
 * way back. It is a {@link WebFilter} (not a GlobalFilter) so it runs before routes are matched.
 */
public class VeilgateWebFilter implements WebFilter, Ordered {

    /** Default name of the session header; the actual name is {@code veilgate.session-header}. */
    public static final String SESSION_HEADER = "X-PQ-Session";
    private static final int VERSION = 2;
    private static final int SID_BYTES = 16;
    private static final int MAX_HELLO_BYTES = 16 * 1024;
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");
    /** Headers a tunnelled request may not set: they describe the outer hop, not the inner request. */
    private static final Set<String> HOP_HEADERS = Set.of("host", "content-length", "transfer-encoding", "connection",
            "accept-encoding");
    /** Response headers that describe the inner hop: neither carried in the record nor copied outside. */
    private static final Set<String> INNER_HOP = Set.of("content-length", "transfer-encoding", "content-encoding", "connection",
            "keep-alive", "trailer");
    static final ObjectMapper JSON = new ObjectMapper();

    private final VeilgateProperties props;
    private final SessionStore store;
    private final VeilgateTokenProvider tokens;
    private final HybridKem kem;
    private final SecureRandom random = new SecureRandom();
    private final String openPath;
    private final String callPath;
    private final String sessionHeader;
    private final VeilgateProperties.Fields fields;
    private final Set<String> hopHeaders;
    private final List<Suite> allowed;
    private final List<PathPattern> protectedPaths;
    private final io.veilgate.config.PathGlobs compress;
    private final HandshakeLimiter handshakes;
    private final Set<String> outerHeaders;
    private final String wsPath;
    /** Marks the WebSocket relay's own loopback requests; never leaves this process and the loopback connection. */
    private final String relaySecret;

    String wsPath() { return wsPath; }
    String relaySecret() { return relaySecret; }

    /** One key set a record of a session may be sealed with, under its store key. */
    record Candidate(String key, SessionData session) {}

    public VeilgateWebFilter(VeilgateProperties props, SessionStore store, VeilgateTokenProvider tokens, HybridKem kem) {
        this.props = props;
        this.store = store;
        this.tokens = tokens;
        this.kem = kem;
        String base = props.getBasePath().replaceAll("/+$", "");
        this.openPath = base + segment(props.getOpenPath());
        this.callPath = base + segment(props.getCallPath());
        this.sessionHeader = props.getSessionHeader();
        this.fields = props.getFields();
        Set<String> hop = new java.util.HashSet<>(HOP_HEADERS);
        hop.add(sessionHeader.toLowerCase());
        this.hopHeaders = Set.copyOf(hop);
        this.allowed = Suite.atLeast(props.getMinLevel());
        if (allowed.isEmpty()) {
            throw new IllegalArgumentException("veilgate.min-level " + props.getMinLevel() + " excludes every suite (use 3 or 5)");
        }
        this.protectedPaths = props.getProtectedPaths().stream().map(PathPatternParser.defaultInstance::parse).toList();
        this.compress = new io.veilgate.config.PathGlobs(props.getCompress() == null ? List.of() : props.getCompress());
        this.wsPath = base + segment(props.getWsPath());
        byte[] secret = new byte[32];
        random.nextBytes(secret);
        this.relaySecret = Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
        this.handshakes = new HandshakeLimiter(props.getHandshakeLimit().getMax(), props.getHandshakeLimit().getWindow());
        this.outerHeaders = props.getOuterHeaders() == null ? Set.of()
                : props.getOuterHeaders().stream().map(h -> h.toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
    }

    /** The key sets of a session, the current token's first. More than one only during a token rotation. */
    Mono<List<Candidate>> candidates(String sid) {
        return Flux.range(0, TokenGenerations.generations(props))
                .concatMap(n -> {
                    String key = TokenGenerations.key(sid, n);
                    return store.find(key).map(session -> new Candidate(key, session));
                })
                .collectList();
    }

    @Override
    public int getOrder() { return Ordered.HIGHEST_PRECEDENCE + 10; }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        PathContainer path = request.getPath().pathWithinApplication();
        boolean hello = path.value().equals(openPath);
        if (hello || path.value().equals(callPath)) {
            applyCors(exchange);
            if (request.getMethod() == HttpMethod.OPTIONS) return preflight(exchange);
            if (request.getMethod() != HttpMethod.POST) return error(exchange, HttpStatus.METHOD_NOT_ALLOWED, "method_not_allowed");
            return hello ? hello(exchange) : call(exchange, chain);
        }
        HttpHeaders incoming = request.getHeaders();
        if (path.value().equals(wsPath) && "websocket".equalsIgnoreCase(incoming.getUpgrade())) {
            String client = clientKey(exchange);
            InetSocketAddress local = request.getLocalAddress();
            String upstream = local == null ? null
                    : (request.getSslInfo() != null ? "wss" : "ws") + "://127.0.0.1:" + local.getPort() + request.getPath().contextPath().value();
            return locked(client).flatMap(isLocked -> isLocked
                    ? error(exchange, HttpStatus.TOO_MANY_REQUESTS, "locked")
                    : chain.filter(exchange.mutate().request(request.mutate().headers(h -> {
                        VeilgateWebSocketHandler.INTERNAL.forEach(h::remove);
                        h.set(VeilgateWebSocketHandler.CLIENT_HEADER, client);
                        if (upstream != null) h.set(VeilgateWebSocketHandler.LOCAL_HEADER, upstream);
                    }).build()).build()));
        }
        // The relay's own loopback request for the application's WebSocket: it came through the tunnel.
        String relay = incoming.getFirst(VeilgateWebSocketHandler.RELAY_HEADER);
        boolean internal = VeilgateWebSocketHandler.INTERNAL.stream().anyMatch(incoming::containsKey);
        ServerWebExchange plain = !internal ? exchange : exchange.mutate().request(request.mutate()
                .headers(h -> VeilgateWebSocketHandler.INTERNAL.forEach(h::remove)).build()).build();
        if (relay != null && java.security.MessageDigest.isEqual(relay.getBytes(StandardCharsets.UTF_8),
                relaySecret.getBytes(StandardCharsets.UTF_8))) {
            return chain.filter(plain);
        }
        // Sensitive endpoints may be declared tunnel-only: refuse them in plaintext.
        for (PathPattern p : protectedPaths) {
            if (p.matches(path)) return bare(exchange.getResponse(), HttpStatus.FORBIDDEN);   // no body: nothing says why
        }
        return chain.filter(plain);
    }

    // ---------------------------------------------------------------- open (handshake)

    private Mono<Void> hello(ServerWebExchange exchange) {
        String client = clientKey(exchange);
        return locked(client).flatMap(isLocked -> {
            if (isLocked) return error(exchange, HttpStatus.TOO_MANY_REQUESTS, "locked");
            if (!handshakes.allow(client)) return error(exchange, HttpStatus.TOO_MANY_REQUESTS, "rate_limited");
            return readBody(exchange, MAX_HELLO_BYTES).flatMap(body -> {
                if (body.length < Envelope.MIN_LENGTH) return badRequest(exchange);
                // The envelope opens only with a token this server accepts; which one tells us the client's token.
                String token = null;
                Envelope.Keys keys = null;
                byte[] opened = null;
                for (String candidate : TokenGenerations.tokens(tokens, props)) {
                    Envelope.Keys k = Envelope.keys(candidate);
                    try {
                        opened = Envelope.open(k.c2s(), Envelope.requestAad(), body);
                        token = candidate;
                        keys = k;
                        break;
                    } catch (GeneralSecurityException e) {
                        // not sealed with this token: try the next one
                    }
                }
                if (token == null) {
                    return store.recordFailure(client, props.getLockout().getDuration())
                            .then(Mono.defer(() -> error(exchange, HttpStatus.UNAUTHORIZED, "unauthorized")));
                }
                String held = token;
                Envelope.Keys envelope = keys;
                JsonNode req;
                try { req = JSON.readTree(opened); } catch (Exception e) { return badRequest(exchange); }
                if (req == null || req.path(fields.getV()).asInt(-1) != VERSION || !req.path(fields.getSuites()).isArray()) return badRequest(exchange);
                List<String> offered = new ArrayList<>();
                req.path(fields.getSuites()).forEach(n -> offered.add(n.asText()));
                // The client's most-preferred suite that meets our minimum level.
                Optional<Suite> pick = offered.stream().map(Suite::byId).flatMap(Optional::stream).filter(allowed::contains).findFirst();
                if (pick.isEmpty()) return suiteRequired(exchange, allowed.get(0), envelope, body);
                Suite suite = pick.get();
                // The client sent the public key of its FIRST preference; if we chose another suite it must resend.
                if (!suite.id().equals(offered.get(0))) return suiteRequired(exchange, suite, envelope, body);
                byte[] pk;
                HybridKem.Encapsulation enc;
                try {
                    pk = Base64.getDecoder().decode(req.path(fields.getPk()).asText(""));
                    enc = kem.encapsulate(suite, pk);
                } catch (IllegalArgumentException e) {
                    return badRequest(exchange);
                }
                byte[] sidBytes = new byte[16];
                random.nextBytes(sidBytes);
                String sid = Base64.getUrlEncoder().withoutPadding().encodeToString(sidBytes);
                ObjectNode res = JSON.createObjectNode();
                res.put(fields.getV(), VERSION).put(fields.getSuite(), suite.id()).put(fields.getSid(), sid)
                        .put(fields.getCt(), Base64.getEncoder().encodeToString(enc.cipherText()));
                // The envelope has shown which token the client holds: one key set, derived from that token.
                KeySchedule.Keys session = KeySchedule.derive(suite, enc.sharedSecret(), held, pk, enc.cipherText());
                return store.create(sid, new SessionData(suite.id(), session.c2s(), session.s2c(), session.chan(), false), props.getPendingTtl())
                        .then(Mono.defer(() -> sealed(exchange, HttpStatus.OK, envelope, body, res)));
            });
        }).onErrorResume(DataBufferLimitException.class, e -> error(exchange, HttpStatus.PAYLOAD_TOO_LARGE, "too_large"));
    }

    private Mono<Void> suiteRequired(ServerWebExchange exchange, Suite suite, Envelope.Keys envelope, byte[] request) {
        ObjectNode body = JSON.createObjectNode();
        body.put("error", "suite_required").put(fields.getSuite(), suite.id());
        return sealed(exchange, HttpStatus.UPGRADE_REQUIRED, envelope, request, body);
    }

    /** Answer a handshake inside the envelope, bound to the request it answers. */
    private Mono<Void> sealed(ServerWebExchange exchange, HttpStatus status, Envelope.Keys envelope, byte[] request, JsonNode json) {
        ServerHttpResponse response = exchange.getResponse();
        byte[] bytes = Envelope.seal(envelope.s2c(), Envelope.responseAad(request),
                Channels.padJson(json.toString().getBytes(StandardCharsets.UTF_8), props.getPad()));
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_OCTET_STREAM);
        response.getHeaders().setContentLength(bytes.length);
        response.getHeaders().setCacheControl("no-store");
        return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
    }

    // ---------------------------------------------------------------- /call

    private Mono<Void> call(ServerWebExchange exchange, WebFilterChain chain) {
        boolean header = !sessionHeader.isEmpty();
        String named = header ? exchange.getRequest().getHeaders().getFirst(sessionHeader) : null;
        if (header && (named == null || named.isEmpty() || named.length() > 64)) return error(exchange, HttpStatus.UNAUTHORIZED, "pq_session");
        String client = clientKey(exchange);
        return locked(client).flatMap(isLocked -> {
            if (isLocked) return error(exchange, HttpStatus.TOO_MANY_REQUESTS, "locked");
            return readBody(exchange, props.getMaxBodySize() + Records.MIN_LENGTH + (header ? 0 : SID_BYTES))
                    .onErrorResume(DataBufferLimitException.class, e -> Mono.just(TOO_LARGE))
                    .flatMap(body -> {
                        if (body == TOO_LARGE) return error(exchange, HttpStatus.PAYLOAD_TOO_LARGE, "too_large");
                        if (header) return candidates(named).flatMap(found -> open(exchange, chain, client, found, body));
                        // No session header: the session id is the first 16 bytes of the body, the record follows.
                        if (body.length < SID_BYTES) return error(exchange, HttpStatus.UNAUTHORIZED, "pq_session");
                        String sid = Base64.getUrlEncoder().withoutPadding().encodeToString(java.util.Arrays.copyOfRange(body, 0, SID_BYTES));
                        byte[] record = java.util.Arrays.copyOfRange(body, SID_BYTES, body.length);
                        return candidates(sid).flatMap(found -> open(exchange, chain, client, found, record));
                    });
        });
    }

    private static final byte[] TOO_LARGE = new byte[0];

    private Mono<Void> open(ServerWebExchange exchange, WebFilterChain chain, String client, List<Candidate> found, byte[] record) {
        if (found.isEmpty()) return error(exchange, HttpStatus.UNAUTHORIZED, "pq_session");
        if (record.length < Records.MIN_LENGTH) return badRequest(exchange);
        byte[] opened = null;
        Candidate match = null;
        for (Candidate c : found) {
            try {
                opened = Records.open(c.session().c2s(), Records.requestAad(), record);
                match = c;
                break;
            } catch (GeneralSecurityException e) {
                // not sealed with this key set: try the next token generation
            }
        }
        if (match == null) {
            // Wrong token or tampering. Never-authenticated sessions are burned; count the failure.
            return Flux.fromIterable(found).filter(c -> !c.session().authenticated()).concatMap(c -> store.delete(c.key()))
                    .then(store.recordFailure(client, props.getLockout().getDuration()))
                    .then(Mono.defer(() -> error(exchange, HttpStatus.UNAUTHORIZED, "unauthorized")));
        }
        Candidate used = match;
        byte[] plain = opened;
        long counter = Records.counter(record);
        // The client has shown which token it holds: the key sets of the other tokens are no longer needed.
        return Flux.fromIterable(found).filter(c -> c != used).concatMap(c -> store.delete(c.key()))
                .then(store.acceptCounter(used.key(), counter, props.getSeenMax(), props.getSessionTtl()))
                .flatMap(fresh -> fresh ? forward(exchange, chain, used.key(), used.session(), counter, plain)
                        : error(exchange, HttpStatus.CONFLICT, "pq_replay"));
    }

    /** Rebuild the plaintext request from {m,p,b,h} and continue the chain with a sealing response. */
    private Mono<Void> forward(ServerWebExchange exchange, WebFilterChain chain, String sid, SessionData session,
            long requestCounter, byte[] plain) {
        SealingResponse sealing = new SealingResponse(exchange.getResponse(), sid, session.s2c(), requestCounter);
        JsonNode msg;
        byte[] raw = null;
        try {
            Records.Message message = Records.message(plain);
            raw = message.body();
            msg = JSON.readTree(message.head());
        } catch (Exception e) {
            msg = null;
        }
        String method = msg == null ? "" : msg.path("m").asText("GET").toUpperCase();
        String target = msg == null ? "" : msg.path("p").asText("");
        if (msg == null || !msg.isObject() || !METHODS.contains(method) || !target.startsWith("/") || target.startsWith("//")) {
            return sealing.seal(400, errorBody("bad_request"));
        }
        // The client can read a compressed response (z) and this path is declared compressible.
        int query = target.indexOf('?');
        sealing.compress = msg.path("z").asInt(0) == 1 && compress.matches(query < 0 ? target : target.substring(0, query));
        URI uri;
        try {
            uri = innerUri(exchange.getRequest().getURI(), target);
        } catch (RuntimeException e) {
            return sealing.seal(400, errorBody("bad_request"));
        }
        JsonNode b = msg.get("b");
        byte[] body;
        try {
            // A raw body (a file, a multipart form) is handed on byte for byte; a JSON value is serialised.
            body = raw != null ? raw : b == null || b.isNull() ? null : JSON.writeValueAsBytes(b);
        } catch (JsonProcessingException e) {
            return sealing.seal(400, errorBody("bad_request"));
        }
        JsonNode h = msg.path("h");
        boolean rawBody = raw != null;
        ServerHttpRequest mutated = exchange.getRequest().mutate()
                .method(HttpMethod.valueOf(method))
                .uri(uri)
                .headers(headers -> {
                    if (!props.isInheritHeaders()) {
                        // Strict mode: nothing of the outer request reaches the application except its Host.
                        String host = headers.getFirst(HttpHeaders.HOST);
                        headers.clear();
                        if (host != null) headers.set(HttpHeaders.HOST, host);
                    }
                    if (!sessionHeader.isEmpty()) headers.remove(sessionHeader);
                    headers.remove(HttpHeaders.CONTENT_LENGTH);
                    headers.remove(HttpHeaders.CONTENT_TYPE);
                    headers.remove(HttpHeaders.TRANSFER_ENCODING);
                    headers.remove(HttpHeaders.ACCEPT_ENCODING);   // the response must come back uncompressed to be sealed
                    for (Iterator<Map.Entry<String, JsonNode>> it = h.fields(); it.hasNext();) {
                        Map.Entry<String, JsonNode> e = it.next();
                        if (!hopHeaders.contains(e.getKey().toLowerCase()) && e.getValue().isValueNode()) {
                            headers.set(e.getKey(), e.getValue().asText());
                        }
                    }
                    if (body != null) {
                        if (headers.getFirst(HttpHeaders.CONTENT_TYPE) == null) {
                            headers.setContentType(rawBody ? MediaType.APPLICATION_OCTET_STREAM : MediaType.APPLICATION_JSON);
                        }
                        headers.setContentLength(body.length);
                    }
                })
                .build();
        ServerHttpRequest inner = new ServerHttpRequestDecorator(mutated) {
            @Override
            public Flux<DataBuffer> getBody() {
                return body == null ? Flux.empty() : Flux.defer(() -> Flux.just(exchange.getResponse().bufferFactory().wrap(body)));
            }
        };
        return chain.filter(new TunnelExchange(exchange.mutate().request(inner).response(sealing).build(), inner))
                // No route, a thrown handler error…: still answer inside the tunnel.
                .onErrorResume(e -> sealing.isSealed() ? Mono.error(e) : sealing.sealError(e))
                .then(Mono.defer(() -> sealing.isSealed() ? Mono.empty() : sealing.seal(-1, null)));
    }

    private static final org.springframework.core.ResolvableType FORM_DATA = org.springframework.core.ResolvableType
            .forClassWithGenerics(org.springframework.util.MultiValueMap.class, String.class, String.class);
    private static final org.springframework.core.ResolvableType MULTIPART_DATA = org.springframework.core.ResolvableType
            .forClassWithGenerics(org.springframework.util.MultiValueMap.class, String.class, org.springframework.http.codec.multipart.Part.class);
    private static final List<org.springframework.http.codec.HttpMessageReader<?>> READERS =
            org.springframework.http.codec.ServerCodecConfigurer.create().getReaders();

    /**
     * The exchange of a tunnelled request. Spring reads form fields and multipart parts once per
     * exchange, from the request the exchange was created with, which here is the record. They
     * are read from the restored request instead.
     */
    private static final class TunnelExchange extends org.springframework.web.server.ServerWebExchangeDecorator {
        private final Mono<org.springframework.util.MultiValueMap<String, String>> form;
        private final Mono<org.springframework.util.MultiValueMap<String, org.springframework.http.codec.multipart.Part>> multipart;

        TunnelExchange(ServerWebExchange delegate, ServerHttpRequest inner) {
            super(delegate);
            this.form = read(inner, MediaType.APPLICATION_FORM_URLENCODED, FORM_DATA);
            this.multipart = read(inner, MediaType.MULTIPART_FORM_DATA, MULTIPART_DATA);
        }

        @SuppressWarnings("unchecked")
        private static <T> Mono<org.springframework.util.MultiValueMap<String, T>> read(ServerHttpRequest request, MediaType type,
                org.springframework.core.ResolvableType target) {
            Mono<org.springframework.util.MultiValueMap<String, T>> empty =
                    Mono.just(org.springframework.util.CollectionUtils.unmodifiableMultiValueMap(new org.springframework.util.LinkedMultiValueMap<>()));
            MediaType sent;
            try {
                sent = request.getHeaders().getContentType();
            } catch (org.springframework.http.InvalidMediaTypeException e) {
                return empty;
            }
            if (sent == null || !type.isCompatibleWith(sent)) return empty;
            for (org.springframework.http.codec.HttpMessageReader<?> reader : READERS) {
                if (reader.canRead(target, type)) {
                    return ((org.springframework.http.codec.HttpMessageReader<org.springframework.util.MultiValueMap<String, T>>) reader)
                            .readMono(target, request, Map.of()).switchIfEmpty(empty).cache();
                }
            }
            return empty;
        }

        @Override
        public Mono<org.springframework.util.MultiValueMap<String, String>> getFormData() { return form; }

        @Override
        public Mono<org.springframework.util.MultiValueMap<String, org.springframework.http.codec.multipart.Part>> getMultipartData() { return multipart; }
    }

    /** Normalise a configured path segment to a single leading slash and no trailing slash, so {@code base + segment} is clean. */
    private static String segment(String value) {
        String s = value == null ? "" : value.trim();
        s = s.replaceAll("^/+", "").replaceAll("/+$", "");
        return "/" + s;
    }

    private static URI innerUri(URI outer, String target) {
        int q = target.indexOf('?');
        String rawPath = q < 0 ? target : target.substring(0, q);
        String rawQuery = q < 0 ? null : target.substring(q + 1);
        UriComponentsBuilder b = UriComponentsBuilder.fromUri(outer).replacePath(rawPath).replaceQuery(rawQuery).fragment(null);
        try {
            return b.build(true).toUri();          // already percent-encoded
        } catch (IllegalArgumentException e) {
            return b.build().encode().toUri();     // raw characters (spaces, non-ASCII): encode them
        }
    }

    /** Buffers the downstream response and replaces it with one sealed record (spec §5). */
    private final class SealingResponse extends ServerHttpResponseDecorator {
        private final String sid;
        private final byte[] s2c;
        private final long requestCounter;
        private final AtomicBoolean sealed = new AtomicBoolean();
        /** Whether the response may be compressed before it is sealed (the client can read it, the path allows it). */
        volatile boolean compress;
        /** What the application sets; carried inside the record instead of on the outer response. */
        private final HttpHeaders inner = new HttpHeaders();

        @Override
        public HttpHeaders getHeaders() { return inner; }

        SealingResponse(ServerHttpResponse delegate, String sid, byte[] s2c, long requestCounter) {
            super(delegate);
            this.sid = sid;
            this.s2c = s2c;
            this.requestCounter = requestCounter;
        }

        boolean isSealed() { return sealed.get(); }

        @Override
        public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
            return DataBufferUtils.join(Flux.from(body))
                    .map(buf -> {
                        byte[] bytes = new byte[buf.readableByteCount()];
                        buf.read(bytes);
                        DataBufferUtils.release(buf);
                        return bytes;
                    })
                    .defaultIfEmpty(new byte[0])
                    .flatMap(bytes -> seal(-1, bytes));
        }

        @Override
        public Mono<Void> writeAndFlushWith(Publisher<? extends Publisher<? extends DataBuffer>> body) {
            return writeWith(Flux.from(body).concatMap(p -> p));
        }

        @Override
        public Mono<Void> setComplete() {
            return sealed.get() ? getDelegate().setComplete() : seal(-1, null);
        }

        Mono<Void> sealError(Throwable e) {
            int status = e instanceof ResponseStatusException rse ? rse.getStatusCode().value() : 500;
            HttpStatus known = HttpStatus.resolve(status);
            return seal(status, errorBody(known == null ? "error" : known.getReasonPhrase()));
        }

        /** @param status inner status, or -1 to use what the downstream handler set */
        Mono<Void> seal(int status, byte[] body) {
            if (!sealed.compareAndSet(false, true)) return Mono.empty();
            HttpStatusCode set = getDelegate().getStatusCode();
            int s = status > 0 ? status : set == null ? 200 : set.value();
            ObjectNode out = JSON.createObjectNode();
            out.put("s", s);
            byte[] raw = null;
            if (body != null && body.length > 0) {
                if (status > 0) {
                    out.set("b", bodyNode(body));
                } else {
                    // JSON as its value, text as a string; a file, an image or text in another charset as the bytes themselves.
                    MediaType type = inner.getContentType();
                    java.nio.charset.Charset charset = type == null ? null : type.getCharset();
                    Records.BodyKind kind = charset != null && !StandardCharsets.UTF_8.equals(charset) ? Records.BodyKind.BYTES
                            : Records.bodyKind(inner.getFirst(HttpHeaders.CONTENT_TYPE), body);
                    if (kind == Records.BodyKind.JSON) out.set("b", bodyNode(body));
                    else if (kind == Records.BodyKind.TEXT) out.put("b", new String(body, StandardCharsets.UTF_8));
                    else raw = body;
                }
            }
            ServerHttpResponse outer = getDelegate();
            if (status <= 0) {
                ObjectNode h = JSON.createObjectNode();
                inner.forEach((name, values) -> {
                    String lower = name.toLowerCase(Locale.ROOT);
                    if (INNER_HOP.contains(lower) || values == null || values.isEmpty()) return;
                    if (outerHeaders.contains(lower) || lower.equals("vary") || lower.startsWith("access-control-")) {
                        values.forEach(v -> outer.getHeaders().add(name, v));
                    } else if (values.size() == 1) {
                        h.put(lower, values.get(0));
                    } else {
                        values.forEach(h.putArray(lower)::add);
                    }
                });
                if (!outerHeaders.contains("set-cookie") && !outer.getCookies().isEmpty()) {
                    // Cookies set through addCookie(): carry them inside too.
                    com.fasterxml.jackson.databind.node.ArrayNode cookies = JSON.createArrayNode();
                    JsonNode existing = h.get("set-cookie");
                    if (existing != null) { if (existing.isArray()) cookies.addAll((com.fasterxml.jackson.databind.node.ArrayNode) existing); else cookies.add(existing); }
                    outer.getCookies().values().forEach(list -> list.forEach(c -> cookies.add(c.toString())));
                    outer.getCookies().clear();
                    h.set("set-cookie", cookies.size() == 1 ? cookies.get(0) : cookies);
                }
                if (!h.isEmpty()) out.set("h", h);
            }
            byte[] plain;
            try {
                byte[] message = JSON.writeValueAsBytes(out);
                if (raw != null) message = Records.frame(message, raw);
                if (compress) message = Records.deflate(message);
                plain = Channels.padJson(message, props.getPad());
            } catch (JsonProcessingException e) {
                return Mono.error(e);
            }
            // The session vanished while the application was working: make the client handshake again.
            Mono<Void> gone = Mono.defer(() -> {
                if (!props.isErrorCodes()) return bare(outer, HttpStatus.UNAUTHORIZED);
                byte[] bytes = "{\"error\":\"pq_session\"}".getBytes(StandardCharsets.UTF_8);
                outer.setStatusCode(HttpStatus.UNAUTHORIZED);
                outer.getHeaders().setContentType(MediaType.APPLICATION_JSON);
                outer.getHeaders().setContentLength(bytes.length);
                outer.getHeaders().setCacheControl("no-store");
                return outer.writeWith(Mono.just(outer.bufferFactory().wrap(bytes)));
            });
            return store.nextOutCounter(sid).flatMap(n -> {
                byte[] record = Records.seal(s2c, n, Records.responseAad(requestCounter), plain);
                outer.setStatusCode(HttpStatus.OK);
                HttpHeaders headers = outer.getHeaders();
                headers.remove(HttpHeaders.CONTENT_ENCODING);
                headers.remove(HttpHeaders.TRANSFER_ENCODING);
                headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
                headers.setContentLength(record.length);
                headers.setCacheControl("no-store");
                return outer.writeWith(Mono.just(outer.bufferFactory().wrap(record))).thenReturn(Boolean.TRUE);
            }).switchIfEmpty(gone.thenReturn(Boolean.FALSE)).then();
        }
    }

    /** JSON bodies travel as JSON; anything else as a string. */
    private static JsonNode bodyNode(byte[] body) {
        try {
            JsonNode n = JSON.readTree(body);
            if (n != null && !n.isMissingNode()) return n;
        } catch (Exception ignored) {
            // not JSON
        }
        return TextNode.valueOf(new String(body, StandardCharsets.UTF_8));
    }

    private static byte[] errorBody(String error) {
        return ("{\"error\":" + TextNode.valueOf(error) + "}").getBytes(StandardCharsets.UTF_8);
    }

    // ---------------------------------------------------------------- helpers

    private Mono<Boolean> locked(String client) {
        int max = props.getLockout().getMaxFailures();
        return max <= 0 ? Mono.just(false) : store.failures(client).map(n -> n >= max);
    }

    private static String clientKey(ServerWebExchange exchange) {
        InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
        return remote == null || remote.getAddress() == null ? "unknown" : remote.getAddress().getHostAddress();
    }

    private static Mono<byte[]> readBody(ServerWebExchange exchange, int maxBytes) {
        return DataBufferUtils.join(exchange.getRequest().getBody(), maxBytes)
                .map(buf -> {
                    byte[] bytes = new byte[buf.readableByteCount()];
                    buf.read(bytes);
                    DataBufferUtils.release(buf);
                    return bytes;
                })
                .defaultIfEmpty(new byte[0]);
    }

    private Mono<Void> badRequest(ServerWebExchange exchange) {
        return error(exchange, HttpStatus.BAD_REQUEST, "bad_request");
    }

    /** A plaintext error of the tunnel endpoints: its code, or the bare status when error codes are switched off. */
    private Mono<Void> error(ServerWebExchange exchange, HttpStatus status, String code) {
        if (!props.isErrorCodes()) return bare(exchange.getResponse(), status);
        return json(exchange, status, JSON.createObjectNode().put("error", code));
    }

    private static Mono<Void> bare(ServerHttpResponse response, HttpStatus status) {
        response.setStatusCode(status);
        response.getHeaders().setContentLength(0);
        response.getHeaders().setCacheControl("no-store");
        return response.setComplete();
    }

    private Mono<Void> json(ServerWebExchange exchange, HttpStatus status, JsonNode body) {
        ServerHttpResponse response = exchange.getResponse();
        byte[] bytes = body.toString().getBytes(StandardCharsets.UTF_8);
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setContentLength(bytes.length);
        response.getHeaders().setCacheControl("no-store");
        return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
    }

    private void applyCors(ServerWebExchange exchange) {
        String origin = exchange.getRequest().getHeaders().getOrigin();
        List<String> origins = props.getCors().getAllowedOrigins();
        if (origin == null || origins.isEmpty()) return;
        boolean any = origins.contains("*");
        if (!any && !origins.contains(origin)) return;
        HttpHeaders h = exchange.getResponse().getHeaders();
        boolean credentials = props.getCors().isAllowCredentials();
        h.set(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, any && !credentials ? "*" : origin);
        h.add(HttpHeaders.VARY, HttpHeaders.ORIGIN);
        if (credentials) h.set(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    }

    private Mono<Void> preflight(ServerWebExchange exchange) {
        ServerHttpResponse response = exchange.getResponse();
        HttpHeaders h = response.getHeaders();
        h.set(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS, "POST");
        h.set(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, sessionHeader.isEmpty() ? "Content-Type" : "Content-Type, " + sessionHeader);
        h.set(HttpHeaders.ACCESS_CONTROL_MAX_AGE, "600");
        response.setStatusCode(HttpStatus.NO_CONTENT);
        return response.setComplete();
    }
}
