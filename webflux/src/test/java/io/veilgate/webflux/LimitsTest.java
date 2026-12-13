package io.veilgate.webflux;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.crypto.Suite;
import io.veilgate.webflux.app.TestApp;
import io.veilgate.webflux.client.TestKem;
import io.veilgate.webflux.client.TunnelClient;

/** Handshake limit; and with no outer headers and no padding the cookie travels inside at natural length. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.handshake-limit.max=5",
        "veilgate.outer-headers=",
        "veilgate.pad=0" })
class LimitsTest extends TunnelTestSupport {

    @Test
    void cookieInsideUnpaddedAndHandshakesLimited() throws Exception {
        TunnelClient client = connected();
        TunnelClient.Result r = client.call("GET", "/login");
        assertThat(client.lastHeaders().path("set-cookie").asText()).startsWith("sid=cookie-secret-123");
        assertThat(r.outer().headers().firstValue("set-cookie")).isEmpty();
        int a = client.call("GET", "/size?n=1").outer().body().length;
        int b = client.call("GET", "/size?n=9").outer().body().length;
        assertThat(b - a).isEqualTo(8);

        for (int i = 2; i <= 5; i++) {
            assertThat(client().hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768")).statusCode()).as("handshake %d", i).isEqualTo(200);
        }
        HttpResponse<byte[]> sixth = client().hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768"));
        assertThat(sixth.statusCode()).isEqualTo(429);
        assertThat(TunnelClient.error(sixth)).isEqualTo("rate_limited");
        assertThat(client.call("GET", "/echo").status()).isEqualTo(200);
    }
}
