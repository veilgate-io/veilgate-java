package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.crypto.Suite;
import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TestKem;
import io.veilgate.servlet.client.TunnelClient;

/** A handshake needs no token and costs a key operation, so each client gets a bounded number of them. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.handshake-limit.max=5" })
class HandshakeLimitTest extends TunnelTestSupport {

    @Test
    void handshakesBeyondTheLimitAreRefused() throws Exception {
        TunnelClient served = connected();
        for (int i = 2; i <= 5; i++) {
            assertThat(client().hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768")).statusCode()).as("handshake %d", i).isEqualTo(200);
        }
        HttpResponse<byte[]> sixth = client().hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768"));
        assertThat(sixth.statusCode()).isEqualTo(429);
        assertThat(TunnelClient.error(sixth)).isEqualTo("rate_limited");
        // A session that already exists keeps working: only new handshakes are limited.
        assertThat(served.call("GET", "/echo").status()).isEqualTo(200);
    }
}
