package io.veilgate.webflux;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.veilgate.crypto.Channels;
import io.veilgate.crypto.Records;
import io.veilgate.webflux.app.TestApp;
import io.veilgate.webflux.client.TunnelClient;

/** WebSockets through the tunnel: the application's endpoint is tunnel-only and reached over the relay. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.protected-paths=/secret/**" })
class WebSocketTest extends TunnelTestSupport {
    private static final ObjectMapper JSON = new ObjectMapper();

    /** The client half of a channel, over the JDK WebSocket client. Everything seen on the wire is kept in {@link #wire}. */
    static final class Channel implements WebSocket.Listener {
        final LinkedBlockingQueue<Object> events = new LinkedBlockingQueue<>();
        final ByteArrayOutputStream wire = new ByteArrayOutputStream();
        private final ByteArrayOutputStream part = new ByteArrayOutputStream();
        WebSocket ws;
        Channels.Keys keys;
        long in, out;

        record Closed(int code, String reason) {}

        @Override
        public CompletionStage<?> onBinary(WebSocket webSocket, ByteBuffer data, boolean last) {
            byte[] chunk = new byte[data.remaining()];
            data.get(chunk);
            part.writeBytes(chunk);
            if (last) {
                events.add(part.toByteArray());
                wire.writeBytes(part.toByteArray());
                part.reset();
            }
            webSocket.request(1);
            return null;
        }

        @Override
        public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
            events.add(new Closed(statusCode, reason));
            return null;
        }

        byte[] next() throws InterruptedException {
            Object e = events.poll(10, TimeUnit.SECONDS);
            assertThat(e).as("a record from the server").isInstanceOf(byte[].class);
            return (byte[]) e;
        }

        Closed closed() throws InterruptedException {
            Object e = events.poll(10, TimeUnit.SECONDS);
            assertThat(e).as("the close of the outer connection").isInstanceOf(Closed.class);
            return (Closed) e;
        }

        byte[] open() throws Exception { return Channels.open(keys.s2c(), ++in, Channels.serverAad(), next()); }

        Channels.Frame frame() throws Exception { return Channels.decodeFrame(open()); }

        void send(byte[] bytes) {
            wire.writeBytes(bytes);
            ws.sendBinary(ByteBuffer.wrap(bytes), true).join();
        }

        void frame(int type, byte[] payload) {
            send(Records.seal(keys.c2s(), ++out, Channels.clientAad(), Channels.encodeFrame(type, payload, 256)));
        }
    }

    private Channel channel(TunnelClient client, byte[] chan, ObjectNode first) throws Exception {
        Channel c = new Channel();
        c.ws = HttpClient.newHttpClient().newWebSocketBuilder()
                .buildAsync(URI.create("ws://localhost:" + port + "/pq/ws"), c).get(10, TimeUnit.SECONDS);
        byte[] sn = c.next();
        assertThat(sn).hasSize(16);
        byte[] cn = new byte[16];
        new SecureRandom().nextBytes(cn);
        c.keys = Channels.derive(chan, sn, cn);
        byte[] sid = client.sid().getBytes(StandardCharsets.ISO_8859_1);
        byte[] record = Records.seal(c.keys.c2s(), ++c.out, Channels.clientAad(), Channels.padJson(JSON.writeValueAsBytes(first), 256));
        ByteBuffer message = ByteBuffer.allocate(16 + 1 + sid.length + record.length);
        message.put(cn).put((byte) sid.length).put(sid).put(record);
        c.send(message.array());
        return c;
    }

    private static ObjectNode request(String path) {
        ObjectNode first = JSON.createObjectNode().put("p", path);
        first.putObject("h").put("Authorization", "Bearer ws-jwt-secret");
        first.putArray("pr").add("v1");
        return first;
    }

    @Test
    void messagesAreRelayedAndNothingIsReadableOnTheWire() throws Exception {
        TunnelClient client = connected();
        Channel c = channel(client, client.chan(), request("/secret/chat?room=blue-room"));
        JsonNode accepted = JSON.readTree(c.open());
        assertThat(accepted.path("s").asInt()).isEqualTo(101);
        assertThat(accepted.path("pr").asText()).isEqualTo("v1");
        assertThat(new String(c.frame().payload(), StandardCharsets.UTF_8)).isEqualTo("welcome Bearer ws-jwt-secret room=blue-room v1");

        c.frame(Channels.FRAME_TEXT, "hello there".getBytes(StandardCharsets.UTF_8));
        Channels.Frame echo = c.frame();
        assertThat(echo.type()).isEqualTo(Channels.FRAME_TEXT);
        assertThat(new String(echo.payload(), StandardCharsets.UTF_8)).isEqualTo("echo:hello there");

        byte[] blob = new byte[700];
        new SecureRandom().nextBytes(blob);
        c.frame(Channels.FRAME_BINARY, blob);
        Channels.Frame back = c.frame();
        assertThat(back.type()).isEqualTo(Channels.FRAME_BINARY);
        assertThat(back.payload()).isEqualTo(blob);

        // The application closes: the code and reason arrive inside a record, the outer close says nothing.
        c.frame(Channels.FRAME_TEXT, "bye".getBytes(StandardCharsets.UTF_8));
        Channels.Frame close = c.frame();
        assertThat(close.type()).isEqualTo(Channels.FRAME_CLOSE);
        assertThat(Channels.closeCode(close.payload())).isEqualTo(4001);
        assertThat(Channels.closeReason(close.payload())).isEqualTo("done");
        assertThat(c.closed().code()).isEqualTo(1000);

        String wire = new String(c.wire.toByteArray(), StandardCharsets.ISO_8859_1);
        for (String secret : List.of("/secret/chat", "blue-room", "ws-jwt-secret", "hello there", "welcome", "echo:", TOKEN)) {
            assertThat(wire).as(secret).doesNotContain(secret);
        }
    }

    @Test
    void theApplicationEndpointIsNotReachableInPlaintext() throws Exception {
        Channel plain = new Channel();
        assertThat(HttpClient.newHttpClient().newWebSocketBuilder()
                .buildAsync(URI.create("ws://localhost:" + port + "/secret/chat"), plain))
                .failsWithin(10, TimeUnit.SECONDS);
        // Nor with a made-up relay header.
        assertThat(HttpClient.newHttpClient().newWebSocketBuilder().header("x-veilgate-relay", "guess")
                .buildAsync(URI.create("ws://localhost:" + port + "/secret/chat"), plain))
                .failsWithin(10, TimeUnit.SECONDS);
    }

    @Test
    void wrongKeysUnknownSessionsAndReplaysAreClosed() throws Exception {
        TunnelClient client = connected();
        Channel wrong = channel(client, new byte[32], request("/secret/chat"));
        assertThat(wrong.closed().code()).isEqualTo(Channels.CLOSE_UNAUTHORIZED);

        TunnelClient stranger = new TunnelClient(base(), TOKEN) {
            @Override
            public String sid() { return "AAAAAAAAAAAAAAAAAAAAAA"; }
        };
        Channel unknown = channel(stranger, new byte[32], request("/secret/chat"));
        assertThat(unknown.closed().code()).isEqualTo(Channels.CLOSE_SESSION);

        Channel c = channel(client, client.chan(), request("/secret/chat"));
        assertThat(JSON.readTree(c.open()).path("s").asInt()).isEqualTo(101);
        c.frame();   // welcome
        byte[] record = Records.seal(c.keys.c2s(), ++c.out, Channels.clientAad(),
                Channels.encodeFrame(Channels.FRAME_TEXT, "once".getBytes(StandardCharsets.UTF_8), 256));
        c.send(record);
        assertThat(new String(c.frame().payload(), StandardCharsets.UTF_8)).isEqualTo("echo:once");
        c.send(record);   // the same record again
        assertThat(c.closed().code()).isEqualTo(Channels.CLOSE_BAD_FRAME);
    }

    @Test
    void aPathTheApplicationDoesNotServeIsRefusedInsideTheChannel() throws Exception {
        TunnelClient client = connected();
        Channel c = channel(client, client.chan(), request("/no/such/socket"));
        assertThat(JSON.readTree(c.open()).path("s").asInt()).isEqualTo(404);
        assertThat(c.closed().code()).isEqualTo(Channels.CLOSE_UPSTREAM);
        // Ordinary tunnelled calls on the same session are unaffected.
        assertThat(client.call("GET", "/echo", null, Map.of()).status()).isEqualTo(200);
    }
}
