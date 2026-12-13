package io.veilgate.webflux;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.socket.CloseStatus;
import org.springframework.web.reactive.socket.WebSocketHandler;
import org.springframework.web.reactive.socket.WebSocketMessage;
import org.springframework.web.reactive.socket.WebSocketSession;
import org.springframework.web.reactive.socket.client.WebSocketClient;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.veilgate.config.VeilgateProperties;
import io.veilgate.crypto.Channels;
import io.veilgate.crypto.Records;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;

/**
 * WebSockets through the tunnel (SPEC.md §13) for WebFlux applications and Spring Cloud Gateway.
 *
 * <p>The client opens one WebSocket to {@code {base}{ws}}. Its first record names the WebSocket it
 * wants (path, headers, subprotocols); this handler opens that one, by default on this same server
 * over loopback so that the gateway's own routes apply, and relays every message between the two:
 * sealed on the outside, plain on the inside.
 */
public class VeilgateWebSocketHandler implements WebSocketHandler {

    /** Set by the filter on the upgrade request; never taken from the client and never sent on. */
    static final String CLIENT_HEADER = "x-veilgate-internal-client";
    static final String LOCAL_HEADER = "x-veilgate-internal-upstream";
    /** Carries the filter's relay secret on the loopback request, so tunnel-only paths accept it. */
    static final String RELAY_HEADER = "x-veilgate-relay";
    static final Set<String> INTERNAL = Set.of(CLIENT_HEADER, LOCAL_HEADER, RELAY_HEADER);

    /** Headers that describe one hop or the outer upgrade. */
    private static final Set<String> SKIPPED = Set.of("host", "content-length", "transfer-encoding", "connection", "keep-alive",
            "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "upgrade", "expect",
            "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-protocol",
            "sec-websocket-accept", CLIENT_HEADER, LOCAL_HEADER, RELAY_HEADER);
    private static final Pattern STATUS = Pattern.compile("\\b([1-5]\\d\\d)\\b");
    private static final SecureRandom RANDOM = new SecureRandom();

    private final VeilgateProperties props;
    private final SessionStore store;
    private final VeilgateWebFilter filter;
    private final WebSocketClient client;
    private final String wsPath;

    public VeilgateWebSocketHandler(VeilgateProperties props, SessionStore store, VeilgateWebFilter filter, WebSocketClient client) {
        this.props = props;
        this.store = store;
        this.filter = filter;
        this.client = client;
        this.wsPath = filter.wsPath();
    }

    @Override
    public Mono<Void> handle(WebSocketSession outer) {
        Connection c = new Connection(outer);
        Mono<Void> input = outer.receive()
                .map(m -> new Incoming(m.getType() == WebSocketMessage.Type.BINARY, bytes(m.getPayload())))
                .concatMap(c::onMessage)
                .then()
                .onErrorResume(e -> Mono.empty())
                .doFinally(signal -> c.end(1000, ""));
        Mono<Void> output = outer.send(c.out.asFlux().map(record -> outer.binaryMessage(factory -> factory.wrap(record))))
                .onErrorResume(e -> Mono.empty())
                .then(Mono.defer(() -> outer.close(c.status)))
                .onErrorResume(e -> Mono.empty());
        c.start();
        return Mono.when(input, output);
    }

    private record Incoming(boolean binary, byte[] bytes) {}

    private static byte[] bytes(DataBuffer buffer) {
        byte[] out = new byte[buffer.readableByteCount()];
        buffer.read(out);
        return out;
    }

    /** One tunnelled WebSocket: the outer (sealed) connection and the application's (plain) one. */
    private final class Connection {
        private final WebSocketSession outer;
        private final HttpHeaders upgradeHeaders;
        private final byte[] sn = new byte[Channels.NONCE];
        private final int pad = props.getPad();
        final Sinks.Many<byte[]> out = Sinks.many().unicast().onBackpressureBuffer();
        private final Sinks.Many<Function<WebSocketSession, WebSocketMessage>> toApp = Sinks.many().unicast().onBackpressureBuffer();
        volatile CloseStatus status = CloseStatus.NORMAL;
        private volatile CloseStatus appClose = CloseStatus.GOING_AWAY;
        private Channels.Keys keys;
        private boolean open;
        private long inCounter, outCounter;
        private boolean closed;
        private Disposable timer;

        Connection(WebSocketSession outer) {
            this.outer = outer;
            this.upgradeHeaders = outer.getHandshakeInfo().getHeaders();
        }

        synchronized void start() {
            RANDOM.nextBytes(sn);
            timer = Mono.delay(props.getWs().getConnectTimeout())
                    .subscribe(x -> end(keys != null ? Channels.CLOSE_UPSTREAM : Channels.CLOSE_BAD_FRAME, "timeout"));
            out.tryEmitNext(sn.clone());
        }

        // ------------------------------------------------------------ outer -> application

        Mono<Void> onMessage(Incoming message) {
            synchronized (this) {
                if (closed) return Mono.empty();
                if (!message.binary()) { end(Channels.CLOSE_BAD_FRAME, "bad_frame"); return Mono.empty(); }
                if (keys != null) { relay(message.bytes()); return Mono.empty(); }
            }
            return connect(message.bytes()).onErrorResume(e -> { end(Channels.CLOSE_BAD_FRAME, "error"); return Mono.empty(); });
        }

        /** first = cn(16) ‖ sidLength(1) ‖ sid ‖ record */
        private Mono<Void> connect(byte[] first) {
            int nonce = Channels.NONCE;
            if (first.length < nonce + 1) return ended(Channels.CLOSE_BAD_FRAME, "bad_request");
            int sidLength = first[nonce] & 0xff;
            int sidEnd = nonce + 1 + sidLength;
            if (sidLength == 0 || sidLength > 64 || first.length < sidEnd + Records.MIN_LENGTH) return ended(Channels.CLOSE_BAD_FRAME, "bad_request");
            String client = upgradeHeaders.getFirst(CLIENT_HEADER) == null ? "unknown" : upgradeHeaders.getFirst(CLIENT_HEADER);
            String sid = new String(first, nonce + 1, sidLength, StandardCharsets.ISO_8859_1);
            byte[] cn = Arrays.copyOfRange(first, 0, nonce);
            byte[] record = Arrays.copyOfRange(first, sidEnd, first.length);
            int maxFailures = props.getLockout().getMaxFailures();
            Mono<Boolean> locked = maxFailures <= 0 ? Mono.just(false) : store.failures(client).map(n -> n >= maxFailures);
            return locked.flatMap(isLocked -> {
                if (isLocked) return ended(Channels.CLOSE_LOCKED, "locked");
                return filter.candidates(sid).flatMap(found -> {
                    if (found.isEmpty()) return ended(Channels.CLOSE_SESSION, "pq_session");
                    byte[] plain = null;
                    Channels.Keys match = null;
                    for (VeilgateWebFilter.Candidate c : found) {
                        Channels.Keys k = Channels.derive(c.session().chan(), sn, cn);
                        try {
                            plain = Channels.open(k.c2s(), 1, Channels.clientAad(), record);
                            match = k;
                            break;
                        } catch (GeneralSecurityException | RuntimeException e) {
                            // not this token generation
                        }
                    }
                    if (plain == null) {
                        return store.recordFailure(client, props.getLockout().getDuration())
                                .then(Mono.defer(() -> ended(Channels.CLOSE_UNAUTHORIZED, "unauthorized")));
                    }
                    accept(match, plain);
                    return Mono.empty();
                });
            });
        }

        private Mono<Void> ended(int code, String reason) {
            end(code, reason);
            return Mono.empty();
        }

        private synchronized void accept(Channels.Keys match, byte[] plain) {
            if (closed) return;
            keys = match;
            inCounter = 1;
            JsonNode msg;
            try { msg = VeilgateWebFilter.JSON.readTree(plain); } catch (Exception e) { msg = null; }
            String path = msg == null ? "" : msg.path("p").asText("");
            String bare = path.indexOf('?') < 0 ? path : path.substring(0, path.indexOf('?'));
            URI target = null;
            if (msg != null && msg.isObject() && path.startsWith("/") && !path.startsWith("//") && !bare.equals(wsPath)) {
                String configured = props.getWs().getUpstream();
                String base = configured == null || configured.isBlank() ? upgradeHeaders.getFirst(LOCAL_HEADER) : configured.trim();
                try {
                    if (base != null) target = URI.create(base.replaceAll("/+$", "") + path);
                } catch (IllegalArgumentException e) {
                    target = null;
                }
            }
            if (target == null) {
                sendJson(VeilgateWebFilter.JSON.createObjectNode().put("s", 400));
                end(Channels.CLOSE_BAD_FRAME, "bad_request");
                return;
            }
            String sessionHeader = props.getSessionHeader().toLowerCase(Locale.ROOT);
            HttpHeaders headers = new HttpHeaders();
            // Strict headers: nothing of the outer upgrade (cookies included) reaches the application.
            if (props.isInheritHeaders()) {
                upgradeHeaders.forEach((name, values) -> {
                    String lower = name.toLowerCase(Locale.ROOT);
                    if (!SKIPPED.contains(lower) && !lower.equals(sessionHeader)) headers.put(name, new ArrayList<>(values));
                });
            }
            JsonNode h = msg.path("h");
            if (h.isObject()) {
                h.fields().forEachRemaining(e -> {
                    String lower = e.getKey().toLowerCase(Locale.ROOT);
                    if (!SKIPPED.contains(lower) && !lower.equals(sessionHeader) && e.getValue().isValueNode() && !e.getValue().isNull()) {
                        headers.set(e.getKey(), e.getValue().asText());
                    }
                });
            }
            headers.set(RELAY_HEADER, filter.relaySecret());
            List<String> protocols = new ArrayList<>();
            if (msg.path("pr").isArray()) msg.path("pr").forEach(p -> protocols.add(p.asText()));
            WebSocketHandler relay = new WebSocketHandler() {
                @Override
                public List<String> getSubProtocols() { return protocols; }

                @Override
                public Mono<Void> handle(WebSocketSession app) { return bridge(app); }
            };
            try {
                client.execute(target, headers, relay).subscribe(null, this::refused);
            } catch (RuntimeException e) {
                refused(e);
            }
        }

        private synchronized void refused(Throwable error) {
            if (closed) return;
            if (open) {   // the application's connection broke after it was accepted
                sendFrame(Channels.FRAME_CLOSE, Channels.encodeClose(1006, ""));
                end(1000, "");
                return;
            }
            int status = 502;
            if (error.getClass().getSimpleName().contains("Handshake") && error.getMessage() != null) {
                Matcher m = STATUS.matcher(error.getMessage());
                if (m.find()) status = Integer.parseInt(m.group(1));
            }
            sendJson(VeilgateWebFilter.JSON.createObjectNode().put("s", status));
            end(Channels.CLOSE_UPSTREAM, status == 502 ? "upstream" : "refused");
        }

        private void relay(byte[] record) {
            Channels.Frame frame;
            try {
                frame = Channels.decodeFrame(Channels.open(keys.c2s(), ++inCounter, Channels.clientAad(), record));
            } catch (GeneralSecurityException | RuntimeException e) {
                end(Channels.CLOSE_BAD_FRAME, "bad_record");
                return;
            }
            if (!open) { end(Channels.CLOSE_BAD_FRAME, "not_open"); return; }
            byte[] payload = frame.payload();
            switch (frame.type()) {
                case Channels.FRAME_TEXT -> {
                    String text = new String(payload, StandardCharsets.UTF_8);
                    toApp.tryEmitNext(app -> app.textMessage(text));
                }
                case Channels.FRAME_BINARY -> toApp.tryEmitNext(app -> app.binaryMessage(factory -> factory.wrap(payload)));
                case Channels.FRAME_CLOSE -> {
                    int code = Channels.closeCode(payload);
                    appClose = new CloseStatus(code == 1000 || (code >= 3000 && code <= 4999) ? code : 1000, Channels.closeReason(payload));
                    end(1000, "");
                }
                default -> end(Channels.CLOSE_BAD_FRAME, "bad_frame");
            }
        }

        // ------------------------------------------------------------ application -> outer

        private Mono<Void> bridge(WebSocketSession app) {
            synchronized (this) {
                if (closed) return app.close(CloseStatus.GOING_AWAY);
                open = true;
                if (timer != null) timer.dispose();
                ObjectNode accepted = VeilgateWebFilter.JSON.createObjectNode().put("s", 101);
                String protocol = app.getHandshakeInfo().getSubProtocol();
                if (protocol != null && !protocol.isEmpty()) accepted.put("pr", protocol);
                sendJson(accepted);
            }
            Mono<Void> send = app.send(toApp.asFlux().map(make -> make.apply(app)))
                    .then(Mono.defer(() -> app.close(appClose)))
                    .onErrorResume(e -> Mono.empty());
            Mono<Void> receive = app.receive()
                    .doOnNext(m -> {
                        if (m.getType() == WebSocketMessage.Type.TEXT) fromApp(Channels.FRAME_TEXT, bytes(m.getPayload()));
                        else if (m.getType() == WebSocketMessage.Type.BINARY) fromApp(Channels.FRAME_BINARY, bytes(m.getPayload()));
                    })
                    .then(app.closeStatus().defaultIfEmpty(CloseStatus.NO_STATUS_CODE))
                    .doOnNext(this::appClosed)
                    .then();
            return Mono.when(send, receive);
        }

        private synchronized void fromApp(int type, byte[] payload) { sendFrame(type, payload); }

        private synchronized void appClosed(CloseStatus closeStatus) {
            if (closed) return;
            String reason = closeStatus.getReason() == null ? "" : closeStatus.getReason();
            sendFrame(Channels.FRAME_CLOSE, Channels.encodeClose(closeStatus.getCode(), reason));
            end(1000, "");
        }

        // ------------------------------------------------------------ sending and closing

        private void sendFrame(int type, byte[] payload) { sendRecord(Channels.encodeFrame(type, payload, pad)); }

        private void sendJson(JsonNode value) {
            sendRecord(Channels.padJson(value.toString().getBytes(StandardCharsets.UTF_8), pad));
        }

        private void sendRecord(byte[] plain) {
            if (closed || keys == null) return;
            out.tryEmitNext(Records.seal(keys.s2c(), ++outCounter, Channels.serverAad(), plain));
        }

        synchronized void end(int code, String reason) {
            if (closed) return;
            closed = true;
            if (timer != null) timer.dispose();
            status = new CloseStatus(code, reason);
            out.tryEmitComplete();      // flushes what was sent, then the outer connection closes with `status`
            toApp.tryEmitComplete();    // then the application's connection closes with `appClose`
        }
    }

    static String clientKey(InetSocketAddress remote) {
        return remote == null || remote.getAddress() == null ? "unknown" : remote.getAddress().getHostAddress();
    }
}
