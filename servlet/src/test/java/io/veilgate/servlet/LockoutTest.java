package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.crypto.Suite;
import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TestKem;
import io.veilgate.servlet.client.TunnelClient;

/** A client with the wrong token completes the handshake but its first record does not open. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.lockout.max-failures=3" })
class LockoutTest extends TunnelTestSupport {

    @Test
    void wrongTokenIsUnauthorizedThenLocked() throws Exception {
        TunnelClient good = connected();
        assertThat(good.call("GET", "/echo").status()).isEqualTo(200);

        for (int attempt = 1; attempt <= 3; attempt++) {
            // The handshake is sealed with the token: a wrong one is refused there, and counted.
            HttpResponse<byte[]> res = new TunnelClient(base(), "not-the-token").hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768"));
            assertThat(res.statusCode()).as("attempt %d", attempt).isEqualTo(401);
            assertThat(TunnelClient.error(res)).isEqualTo("unauthorized");
        }

        // Three failures from this address: locked, for the handshake and for calls, good token or not.
        HttpResponse<byte[]> hello = client().hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768"));
        assertThat(hello.statusCode()).isEqualTo(429);
        assertThat(TunnelClient.error(hello)).isEqualTo("locked");

        HttpResponse<byte[]> call = good.send(good.seal("GET", "/echo", null, Map.of()));
        assertThat(call.statusCode()).isEqualTo(429);
        assertThat(TunnelClient.error(call)).isEqualTo("locked");

        // Plain requests are not affected by the tunnel lockout.
        assertThat(good.plain("GET", "/echo", Map.of()).statusCode()).isEqualTo(200);
    }
}
