package io.veilgate.servlet;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.net.http.WebSocketHandshakeException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.veilgate.config.VeilgateProperties;
import io.veilgate.crypto.Channels;
import io.veilgate.crypto.Records;
import io.veilgate.session.SyncSessionStore;
import jakarta.servlet.ServletContext;
import jakarta.websocket.CloseReason;
import jakarta.websocket.DeploymentException;
import jakarta.websocket.Endpoint;
import jakarta.websocket.EndpointConfig;
import jakarta.websocket.HandshakeResponse;
import jakarta.websocket.MessageHandler;
import jakarta.websocket.Session;
import jakarta.websocket.server.HandshakeRequest;
import jakarta.websocket.server.ServerContainer;
import jakarta.websocket.server.ServerEndpointConfig;

/**
 * WebSockets through the tunnel (SPEC.md §13) for servlet containers with Jakarta WebSocket 2.1.
 *
 * <p>The client opens one WebSocket to {@code {base}{ws}}. Its first record names the WebSocket it
 * wants (path, headers, subprotocols); this endpoint opens that one on the application, by default
 * on this same server over loopback, and relays every message between the two: sealed on the outside,
 * plain on the inside. The application's own WebSocket endpoints need no changes.
 */
final class VeilgateWebSocketEndpoint extends Endpoint {

    /** What the endpoint needs from the filter. {@code relaySecret} marks this endpoint's own loopback requests. */
    record Settings(VeilgateProperties props, SyncSessionStore store, String wsPath, String relaySecret) {}

    /** Set by the filter on the upgrade request; never taken from the client and never sent on. */
    static final String CLIENT_HEADER = "x-veilgate-internal-client";
    static final String LOCAL_HEADER = "x-veilgate-internal-upstream";
    /** Carries {@link Settings#relaySecret()} on the loopback request, so tunnel-only paths accept it. */
    static final String RELAY_HEADER = "x-veilgate-relay";

    private static final System.Logger LOG = System.getLogger(VeilgateWebSocketEndpoint.class.getName());
    private static final String HEADERS = VeilgateWebSocketEndpoint.class.getName() + ".headers";
    private static final String CONNECTION = VeilgateWebSocketEndpoint.class.getName() + ".connection";
    /** Headers that describe one hop or the outer upgrade, or that the JDK client sets itself. */
    private static final Set<String> SKIPPED = Set.of("host", "content-length", "transfer-encoding", "connection", "keep-alive",
            "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "upgrade", "expect",
            "sec-websocket-key", "sec-websocket-version", "sec-websocket-extensions", "sec-websocket-protocol",
            "sec-websocket-accept", CLIENT_HEADER, LOCAL_HEADER, RELAY_HEADER);
    private static final SecureRandom RANDOM = new SecureRandom();

    private static final class Shared {
        static final HttpClient HTTP = HttpClient.newHttpClient();
        static final ScheduledExecutorService TIMER = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "veilgate-ws-timer");
            t.setDaemon(true);
            return t;
        });
    }

    /** Register the endpoint at {@code settings.wsPath()}. @return false when the container has no WebSocket support */
    static boolean register(ServletContext context, Settings settings) throws DeploymentException {
        if (!(context.getAttribute(ServerContainer.class.getName()) instanceof ServerContainer container)) return false;
        container.addEndpoint(ServerEndpointConfig.Builder.create(VeilgateWebSocketEndpoint.class, settings.wsPath())
                .configurator(new ServerEndpointConfig.Configurator() {
                    @Override
                    public <T> T getEndpointInstance(Class<T> type) {
                        return type.cast(new VeilgateWebSocketEndpoint(settings));
                    }

                    @Override
                    public void modifyHandshake(ServerEndpointConfig sec, HandshakeRequest request, HandshakeResponse response) {
                        Map<String, String> headers = new LinkedHashMap<>();
                        request.getHeaders().forEach((name, values) -> {
                            if (name != null && values != null && !values.isEmpty()) {
                                headers.put(name.toLowerCase(Locale.ROOT), String.join(", ", values));
                            }
                        });
                        sec.getUserProperties().put(HEADERS, headers);
                    }
                }).build());
        return true;
    }

    private final Settings settings;

    VeilgateWebSocketEndpoint(Settings settings) { this.settings = settings; }

    @Override
    @SuppressWarnings("unchecked")
    public void onOpen(Session session, EndpointConfig config) {
        Map<String, String> headers = config.getUserProperties().get(HEADERS) instanceof Map<?, ?> m ? (Map<String, String>) m : Map.of();
        session.setMaxBinaryMessageBufferSize(settings.props().getMaxBodySize() + 512);
        Connection connection = new Connection(session, headers);
        session.getUserProperties().put(CONNECTION, connection);
        session.addMessageHandler(ByteBuffer.class, (MessageHandler.Whole<ByteBuffer>) connection::onRecord);
        session.addMessageHandler(String.class, (MessageHandler.Whole<String>) text -> connection.end(Channels.CLOSE_BAD_FRAME, "bad_frame"));
        connection.start();
    }

    @Override
    public void onClose(Session session, CloseReason reason) {
        if (session.getUserProperties().get(CONNECTION) instanceof Connection c) c.end(1000, "");
    }

    @Override
    public void onError(Session session, Throwable error) {
        if (session.getUserProperties().get(CONNECTION) instanceof Connection c) c.end(Channels.CLOSE_BAD_FRAME, "error");
    }

    /** One tunnelled WebSocket: the outer (sealed) connection and the application's (plain) one. */
    private final class Connection implements WebSocket.Listener {
        private final Session outer;
        private final Map<String, String> upgradeHeaders;
        private final byte[] sn = new byte[Channels.NONCE];
        private final int pad = settings.props().getPad();
        private final int maxMessage = settings.props().getMaxBodySize();
        private Channels.Keys keys;
        private WebSocket inner;
        private long inCounter, outCounter;
        private boolean closed;
        private ScheduledFuture<?> timer;
        /** The JDK client allows one pending send at a time: sends are chained. */
        private CompletableFuture<?> innerSends = CompletableFuture.completedFuture(null);
        private final StringBuilder text = new StringBuilder();
        private final ByteArrayOutputStream binary = new ByteArrayOutputStream();

        Connection(Session outer, Map<String, String> upgradeHeaders) {
            this.outer = outer;
            this.upgradeHeaders = upgradeHeaders;
        }

        synchronized void start() {
            RANDOM.nextBytes(sn);
            long timeout = Math.max(1, settings.props().getWs().getConnectTimeout().toMillis());
            timer = Shared.TIMER.schedule(() -> end(keys != null ? Channels.CLOSE_UPSTREAM : Channels.CLOSE_BAD_FRAME, "timeout"),
                    timeout, TimeUnit.MILLISECONDS);
            try {
                outer.getBasicRemote().sendBinary(ByteBuffer.wrap(sn));
            } catch (IOException | RuntimeException e) {
                end(Channels.CLOSE_BAD_FRAME, "error");
            }
        }

        // ------------------------------------------------------------ outer -> application

        synchronized void onRecord(ByteBuffer message) {
            if (closed) return;
            byte[] bytes = new byte[message.remaining()];
            message.get(bytes);
            try {
                if (keys == null) connect(bytes); else relay(bytes);
            } catch (RuntimeException e) {
                LOG.log(System.Logger.Level.DEBUG, "Veilgate: WebSocket record failed", e);
                end(Channels.CLOSE_BAD_FRAME, "error");
            }
        }

        /** first = cn(16) ‖ sidLength(1) ‖ sid ‖ record */
        private void connect(byte[] first) {
            int nonce = Channels.NONCE;
            if (first.length < nonce + 1) { end(Channels.CLOSE_BAD_FRAME, "bad_request"); return; }
            int sidLength = first[nonce] & 0xff;
            int sidEnd = nonce + 1 + sidLength;
            if (sidLength == 0 || sidLength > 64 || first.length < sidEnd + Records.MIN_LENGTH) { end(Channels.CLOSE_BAD_FRAME, "bad_request"); return; }
            VeilgateProperties props = settings.props();
            SyncSessionStore store = settings.store();
            String client = upgradeHeaders.getOrDefault(CLIENT_HEADER, "unknown");
            int maxFailures = props.getLockout().getMaxFailures();
            if (maxFailures > 0 && store.failures(client) >= maxFailures) { end(Channels.CLOSE_LOCKED, "locked"); return; }
            String sid = new String(first, nonce + 1, sidLength, StandardCharsets.ISO_8859_1);
            List<VeilgateServletFilter.Candidate> found = VeilgateServletFilter.candidates(store, props, sid);
            if (found.isEmpty()) { end(Channels.CLOSE_SESSION, "pq_session"); return; }
            byte[] cn = java.util.Arrays.copyOfRange(first, 0, nonce);
            byte[] record = java.util.Arrays.copyOfRange(first, sidEnd, first.length);
            byte[] plain = null;
            for (VeilgateServletFilter.Candidate c : found) {
                Channels.Keys k = Channels.derive(c.session().chan(), sn, cn);
                try {
                    plain = Channels.open(k.c2s(), 1, Channels.clientAad(), record);
                    keys = k;
                    break;
                } catch (GeneralSecurityException | RuntimeException e) {
                    // not this token generation
                }
            }
            if (plain == null) {
                store.recordFailure(client, props.getLockout().getDuration());
                end(Channels.CLOSE_UNAUTHORIZED, "unauthorized");
                return;
            }
            inCounter = 1;
            JsonNode msg;
            try { msg = VeilgateServletFilter.JSON.readTree(plain); } catch (IOException e) { msg = null; }
            String path = msg == null ? "" : msg.path("p").asText("");
            String bare = path.indexOf('?') < 0 ? path : path.substring(0, path.indexOf('?'));
            URI target = null;
            if (msg != null && msg.isObject() && path.startsWith("/") && !path.startsWith("//") && !bare.equals(settings.wsPath())) {
                String configured = props.getWs().getUpstream();
                String base = configured == null || configured.isBlank() ? upgradeHeaders.get(LOCAL_HEADER) : configured.trim();
                try {
                    if (base != null) target = URI.create(base.replaceAll("/+$", "") + path);
                } catch (IllegalArgumentException e) {
                    target = null;
                }
            }
            if (target == null) {
                sendJson(VeilgateServletFilter.JSON.createObjectNode().put("s", 400));
                end(Channels.CLOSE_BAD_FRAME, "bad_request");
                return;
            }
            String sessionHeader = props.getSessionHeader().toLowerCase(Locale.ROOT);
            Map<String, String> headers = new LinkedHashMap<>();
            // Strict headers: nothing of the outer upgrade (cookies included) reaches the application.
            if (props.isInheritHeaders()) {
                upgradeHeaders.forEach((name, value) -> {
                    if (!SKIPPED.contains(name) && !name.equals(sessionHeader)) headers.put(name, value);
                });
            }
            JsonNode h = msg.path("h");
            if (h.isObject()) {
                h.fields().forEachRemaining(e -> {
                    String name = e.getKey().toLowerCase(Locale.ROOT);
                    if (!SKIPPED.contains(name) && !name.equals(sessionHeader) && e.getValue().isValueNode() && !e.getValue().isNull()) {
                        headers.put(name, e.getValue().asText());
                    }
                });
            }
            headers.put(RELAY_HEADER, settings.relaySecret());
            List<String> protocols = new ArrayList<>();
            if (msg.path("pr").isArray()) msg.path("pr").forEach(p -> protocols.add(p.asText()));
            try {
                WebSocket.Builder builder = Shared.HTTP.newWebSocketBuilder().connectTimeout(props.getWs().getConnectTimeout());
                headers.forEach(builder::header);
                if (!protocols.isEmpty()) {
                    builder.subprotocols(protocols.get(0), protocols.subList(1, protocols.size()).toArray(String[]::new));
                }
                builder.buildAsync(target, this).whenComplete((ws, error) -> { if (error != null) refused(error); });
            } catch (RuntimeException e) {
                refused(e);
            }
        }

        private synchronized void refused(Throwable error) {
            if (closed) return;
            Throwable cause = error instanceof java.util.concurrent.CompletionException && error.getCause() != null ? error.getCause() : error;
            if (cause instanceof WebSocketHandshakeException refusal && refusal.getResponse() != null) {
                sendJson(VeilgateServletFilter.JSON.createObjectNode().put("s", refusal.getResponse().statusCode()));
                end(Channels.CLOSE_UPSTREAM, "refused");
            } else {
                sendJson(VeilgateServletFilter.JSON.createObjectNode().put("s", 502));
                end(Channels.CLOSE_UPSTREAM, "upstream");
            }
        }

        private void relay(byte[] record) {
            Channels.Frame frame;
            try {
                frame = Channels.decodeFrame(Channels.open(keys.c2s(), ++inCounter, Channels.clientAad(), record));
            } catch (GeneralSecurityException | RuntimeException e) {
                end(Channels.CLOSE_BAD_FRAME, "bad_record");
                return;
            }
            WebSocket ws = inner;
            if (ws == null || ws.isOutputClosed()) { end(Channels.CLOSE_BAD_FRAME, "not_open"); return; }
            byte[] payload = frame.payload();
            switch (frame.type()) {
                case Channels.FRAME_TEXT -> {
                    String value = new String(payload, StandardCharsets.UTF_8);
                    innerSends = innerSends.thenCompose(x -> ws.sendText(value, true));
                }
                case Channels.FRAME_BINARY -> innerSends = innerSends.thenCompose(x -> ws.sendBinary(ByteBuffer.wrap(payload), true));
                case Channels.FRAME_CLOSE -> {
                    closed = true;
                    if (timer != null) timer.cancel(false);
                    int code = Channels.closeCode(payload);
                    int sendable = code == 1000 || (code >= 3000 && code <= 4999) ? code : 1000;
                    String reason = Channels.closeReason(payload);
                    innerSends.thenCompose(x -> ws.sendClose(sendable, reason)).exceptionally(e -> { ws.abort(); return null; });
                    closeOuter(1000, "");
                }
                default -> end(Channels.CLOSE_BAD_FRAME, "bad_frame");
            }
        }

        // ------------------------------------------------------------ application -> outer

        @Override
        public synchronized void onOpen(WebSocket webSocket) {
            if (closed) { webSocket.abort(); return; }
            inner = webSocket;
            if (timer != null) timer.cancel(false);
            ObjectNode accepted = VeilgateServletFilter.JSON.createObjectNode().put("s", 101);
            String protocol = webSocket.getSubprotocol();
            if (protocol != null && !protocol.isEmpty()) accepted.put("pr", protocol);
            sendJson(accepted);
            webSocket.request(1);
        }

        @Override
        public synchronized CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
            text.append(data);
            if (text.length() > maxMessage) { end(Channels.CLOSE_UPSTREAM, "too_large"); return null; }
            if (last) {
                sendFrame(Channels.FRAME_TEXT, text.toString().getBytes(StandardCharsets.UTF_8));
                text.setLength(0);
            }
            webSocket.request(1);
            return null;
        }

        @Override
        public synchronized CompletionStage<?> onBinary(WebSocket webSocket, ByteBuffer data, boolean last) {
            byte[] chunk = new byte[data.remaining()];
            data.get(chunk);
            binary.writeBytes(chunk);
            if (binary.size() > maxMessage) { end(Channels.CLOSE_UPSTREAM, "too_large"); return null; }
            if (last) {
                sendFrame(Channels.FRAME_BINARY, binary.toByteArray());
                binary.reset();
            }
            webSocket.request(1);
            return null;
        }

        @Override
        public synchronized CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
            if (!closed) {
                sendFrame(Channels.FRAME_CLOSE, Channels.encodeClose(statusCode == 0 ? 1005 : statusCode, reason == null ? "" : reason));
                end(1000, "");
            }
            return null;
        }

        @Override
        public synchronized void onError(WebSocket webSocket, Throwable error) {
            if (closed) return;
            sendFrame(Channels.FRAME_CLOSE, Channels.encodeClose(1006, ""));
            end(1000, "");
        }

        // ------------------------------------------------------------ sending and closing

        private void sendFrame(int type, byte[] payload) { sendRecord(Channels.encodeFrame(type, payload, pad)); }

        private void sendJson(JsonNode value) {
            sendRecord(Channels.padJson(value.toString().getBytes(StandardCharsets.UTF_8), pad));
        }

        private void sendRecord(byte[] plain) {
            if (closed || keys == null || !outer.isOpen()) return;
            try {
                outer.getBasicRemote().sendBinary(ByteBuffer.wrap(Records.seal(keys.s2c(), ++outCounter, Channels.serverAad(), plain)));
            } catch (IOException | RuntimeException e) {
                end(Channels.CLOSE_BAD_FRAME, "error");
            }
        }

        synchronized void end(int code, String reason) {
            if (closed) return;
            closed = true;
            if (timer != null) timer.cancel(false);
            closeOuter(code, reason);
            WebSocket ws = inner;
            if (ws != null && !ws.isOutputClosed()) {
                innerSends.thenCompose(x -> ws.sendClose(1001, "")).exceptionally(e -> { ws.abort(); return null; });
            }
        }

        private void closeOuter(int code, String reason) {
            try {
                if (outer.isOpen()) outer.close(new CloseReason(CloseReason.CloseCodes.getCloseCode(code), reason));
            } catch (IOException | RuntimeException e) {
                // already gone
            }
        }
    }
}
