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
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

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
import io.veilgate.crypto.HybridKem;
import io.veilgate.crypto.KeySchedule;
import io.veilgate.crypto.Records;
import io.veilgate.crypto.Suite;
import io.veilgate.session.SessionData;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * The gateway half of the Veilgate protocol (SPEC.md §4–§7).
 *
 * <p>{@code POST {base}/hello} negotiates a suite and encapsulates to the client's public key.
 * {@code POST {base}/call} opens the request record, <b>restores the original method, path, headers
 * and body</b>, and lets the request continue down the normal chain — route matching, filters and
 * downstream services see an ordinary plaintext request. The response is buffered and sealed on the
 * way back. It is a {@link WebFilter} (not a GlobalFilter) so it runs before routes are matched.
 */
public class VeilgateWebFilter implements WebFilter, Ordered {

    public static final String SESSION_HEADER = "X-PQ-Session";
    private static final int VERSION = 1;
    private static final int MAX_HELLO_BYTES = 16 * 1024;
    private static final Set<String> METHODS = Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS");
    /** Headers a tunnelled request may not set: they describe the outer hop, not the inner request. */
    private static final Set<String> HOP_HEADERS = Set.of("host", "content-length", "transfer-encoding", "connection",
            "accept-encoding", "x-pq-session");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final VeilgateProperties props;
    private final SessionStore store;
    private final VeilgateTokenProvider tokens;
    private final HybridKem kem;
    private final SecureRandom random = new SecureRandom();
    private final String helloPath;
    private final String callPath;
    private final List<Suite> allowed;
    private final List<PathPattern> protectedPaths;

    public VeilgateWebFilter(VeilgateProperties props, SessionStore store, VeilgateTokenProvider tokens, HybridKem kem) {
        this.props = props;
        this.store = store;
        this.tokens = tokens;
        this.kem = kem;
        String base = props.getBasePath().replaceAll("/+$", "");
        this.helloPath = base + "/hello";
        this.callPath = base + "/call";
        this.allowed = Suite.atLeast(props.getMinLevel());
        if (allowed.isEmpty()) {
            throw new IllegalArgumentException("veilgate.min-level " + props.getMinLevel() + " excludes every suite (use 3 or 5)");
        }
        this.protectedPaths = props.getProtectedPaths().stream().map(PathPatternParser.defaultInstance::parse).toList();
    }

    @Override
    public int getOrder() { return Ordered.HIGHEST_PRECEDENCE + 10; }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        PathContainer path = request.getPath().pathWithinApplication();
        boolean hello = path.value().equals(helloPath);
        if (hello || path.value().equals(callPath)) {
            applyCors(exchange);
            if (request.getMethod() == HttpMethod.OPTIONS) return preflight(exchange);
            if (request.getMethod() != HttpMethod.POST) return error(exchange, HttpStatus.METHOD_NOT_ALLOWED, "method_not_allowed");
            return hello ? hello(exchange) : call(exchange, chain);
        }
        // Sensitive endpoints may be declared tunnel-only: refuse them in plaintext.
        for (PathPattern p : protectedPaths) {
            if (p.matches(path)) return error(exchange, HttpStatus.FORBIDDEN, "tunnel_required");
        }
        return chain.filter(exchange);
    }

    // ---------------------------------------------------------------- /hello

    private Mono<Void> hello(ServerWebExchange exchange) {
        String client = clientKey(exchange);
        return locked(client).flatMap(isLocked -> {
            if (isLocked) return error(exchange, HttpStatus.TOO_MANY_REQUESTS, "locked");
            return readBody(exchange, MAX_HELLO_BYTES).flatMap(body -> {
                JsonNode req;
                try { req = JSON.readTree(body); } catch (Exception e) { return badRequest(exchange); }
                if (req == null || req.path("v").asInt(-1) != VERSION || !req.path("suites").isArray()) return badRequest(exchange);
                List<String> offered = new ArrayList<>();
                req.path("suites").forEach(n -> offered.add(n.asText()));
                // The client's most-preferred suite that meets our minimum level.
                Optional<Suite> pick = offered.stream().map(Suite::byId).flatMap(Optional::stream).filter(allowed::contains).findFirst();
                if (pick.isEmpty()) return suiteRequired(exchange, allowed.get(0));
                Suite suite = pick.get();
                // The client sent the public key of its FIRST preference; if we chose another suite it must resend.
                if (!suite.id().equals(offered.get(0))) return suiteRequired(exchange, suite);
                byte[] pk;
                HybridKem.Encapsulation enc;
                try {
                    pk = Base64.getDecoder().decode(req.path("pk").asText(""));
                    enc = kem.encapsulate(suite, pk);
                } catch (IllegalArgumentException e) {
                    return badRequest(exchange);
                }
                KeySchedule.Keys keys = KeySchedule.derive(suite, enc.sharedSecret(), tokens.token(), pk, enc.cipherText());
                byte[] sidBytes = new byte[16];
                random.nextBytes(sidBytes);
                String sid = Base64.getUrlEncoder().withoutPadding().encodeToString(sidBytes);
                ObjectNode res = JSON.createObjectNode();
                res.put("v", VERSION).put("suite", suite.id()).put("sid", sid)
                        .put("ct", Base64.getEncoder().encodeToString(enc.cipherText()));
                return store.create(sid, new SessionData(suite.id(), keys.c2s(), keys.s2c(), keys.chan(), false), props.getPendingTtl())
                        .then(Mono.defer(() -> json(exchange, HttpStatus.OK, res)));
            });
        }).onErrorResume(DataBufferLimitException.class, e -> error(exchange, HttpStatus.PAYLOAD_TOO_LARGE, "too_large"));
    }

    private Mono<Void> suiteRequired(ServerWebExchange exchange, Suite suite) {
        ObjectNode body = JSON.createObjectNode();
        body.put("error", "suite_required").put("suite", suite.id());
        return json(exchange, HttpStatus.UPGRADE_REQUIRED, body);
    }

    // ---------------------------------------------------------------- /call

    private Mono<Void> call(ServerWebExchange exchange, WebFilterChain chain) {
        String sid = exchange.getRequest().getHeaders().getFirst(SESSION_HEADER);
        if (sid == null || sid.isEmpty() || sid.length() > 64) return error(exchange, HttpStatus.UNAUTHORIZED, "pq_session");
        String client = clientKey(exchange);
        return locked(client).flatMap(isLocked -> {
            if (isLocked) return error(exchange, HttpStatus.TOO_MANY_REQUESTS, "locked");
            return readBody(exchange, props.getMaxBodySize() + Records.MIN_LENGTH)
                    .onErrorResume(DataBufferLimitException.class, e -> Mono.just(TOO_LARGE))
                    .flatMap(record -> record == TOO_LARGE
                            ? error(exchange, HttpStatus.PAYLOAD_TOO_LARGE, "too_large")
                            : store.find(sid).map(Optional::of).defaultIfEmpty(Optional.empty())
                                    .flatMap(found -> open(exchange, chain, sid, client, found, record)));
        });
    }

    private static final byte[] TOO_LARGE = new byte[0];

    private Mono<Void> open(ServerWebExchange exchange, WebFilterChain chain, String sid, String client,
            Optional<SessionData> found, byte[] record) {
        if (found.isEmpty()) return error(exchange, HttpStatus.UNAUTHORIZED, "pq_session");
        SessionData session = found.get();
        if (record.length < Records.MIN_LENGTH) return badRequest(exchange);
        byte[] plain;
        try {
            plain = Records.open(session.c2s(), Records.requestAad(), record);
        } catch (GeneralSecurityException e) {
            // Wrong token or tampering. A never-authenticated session is burned; count the failure.
            Mono<Void> burn = session.authenticated() ? Mono.empty() : store.delete(sid);
            return burn.then(store.recordFailure(client, props.getLockout().getDuration()))
                    .then(Mono.defer(() -> error(exchange, HttpStatus.UNAUTHORIZED, "unauthorized")));
        }
        long counter = Records.counter(record);
        return store.acceptCounter(sid, counter, props.getSeenMax(), props.getSessionTtl()).flatMap(fresh ->
                fresh ? forward(exchange, chain, sid, session, counter, plain)
                      : error(exchange, HttpStatus.CONFLICT, "pq_replay"));
    }

    /** Rebuild the plaintext request from {m,p,b,h} and continue the chain with a sealing response. */
    private Mono<Void> forward(ServerWebExchange exchange, WebFilterChain chain, String sid, SessionData session,
            long requestCounter, byte[] plain) {
        SealingResponse sealing = new SealingResponse(exchange.getResponse(), sid, session.s2c(), requestCounter);
        JsonNode msg;
        try { msg = JSON.readTree(plain); } catch (Exception e) { msg = null; }
        String method = msg == null ? "" : msg.path("m").asText("GET").toUpperCase();
        String target = msg == null ? "" : msg.path("p").asText("");
        if (msg == null || !METHODS.contains(method) || !target.startsWith("/") || target.startsWith("//")) {
            return sealing.seal(400, errorBody("bad_request"));
        }
        URI uri;
        try {
            uri = innerUri(exchange.getRequest().getURI(), target);
        } catch (RuntimeException e) {
            return sealing.seal(400, errorBody("bad_request"));
        }
        JsonNode b = msg.get("b");
        byte[] body;
        try {
            body = b == null || b.isNull() ? null : JSON.writeValueAsBytes(b);
        } catch (JsonProcessingException e) {
            return sealing.seal(400, errorBody("bad_request"));
        }
        JsonNode h = msg.path("h");
        ServerHttpRequest mutated = exchange.getRequest().mutate()
                .method(HttpMethod.valueOf(method))
                .uri(uri)
                .headers(headers -> {
                    headers.remove(SESSION_HEADER);
                    headers.remove(HttpHeaders.CONTENT_LENGTH);
                    headers.remove(HttpHeaders.CONTENT_TYPE);
                    headers.remove(HttpHeaders.TRANSFER_ENCODING);
                    headers.remove(HttpHeaders.ACCEPT_ENCODING);   // the response must come back uncompressed to be sealed
                    for (Iterator<Map.Entry<String, JsonNode>> it = h.fields(); it.hasNext();) {
                        Map.Entry<String, JsonNode> e = it.next();
                        if (!HOP_HEADERS.contains(e.getKey().toLowerCase()) && e.getValue().isValueNode()) {
                            headers.set(e.getKey(), e.getValue().asText());
                        }
                    }
                    if (body != null) {
                        if (headers.getFirst(HttpHeaders.CONTENT_TYPE) == null) headers.setContentType(MediaType.APPLICATION_JSON);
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
        return chain.filter(exchange.mutate().request(inner).response(sealing).build())
                // No route, a thrown handler error…: still answer inside the tunnel.
                .onErrorResume(e -> sealing.isSealed() ? Mono.error(e) : sealing.sealError(e))
                .then(Mono.defer(() -> sealing.isSealed() ? Mono.empty() : sealing.seal(-1, null)));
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
            if (body != null && body.length > 0) out.set("b", bodyNode(body));
            byte[] plain;
            try { plain = JSON.writeValueAsBytes(out); } catch (JsonProcessingException e) { return Mono.error(e); }
            return store.nextOutCounter(sid).flatMap(n -> {
                byte[] record = Records.seal(s2c, n, Records.responseAad(requestCounter), plain);
                ServerHttpResponse outer = getDelegate();
                outer.setStatusCode(HttpStatus.OK);
                HttpHeaders headers = outer.getHeaders();
                headers.remove(HttpHeaders.CONTENT_ENCODING);
                headers.remove(HttpHeaders.TRANSFER_ENCODING);
                headers.setContentType(MediaType.APPLICATION_OCTET_STREAM);
                headers.setContentLength(record.length);
                headers.setCacheControl("no-store");
                return outer.writeWith(Mono.just(outer.bufferFactory().wrap(record)));
            });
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

    private Mono<Void> error(ServerWebExchange exchange, HttpStatus status, String code) {
        return json(exchange, status, JSON.createObjectNode().put("error", code));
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
        h.set(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, "Content-Type, " + SESSION_HEADER);
        h.set(HttpHeaders.ACCESS_CONTROL_MAX_AGE, "600");
        response.setStatusCode(HttpStatus.NO_CONTENT);
        return response.setComplete();
    }
}
