package io.veilgate.webflux;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.crypto.Suite;
import io.veilgate.webflux.app.TestApp;
import io.veilgate.webflux.client.TestKem;
import io.veilgate.webflux.client.TunnelClient;

/** Default naming (base {@code /pq}, open {@code /open}, call {@code /call}, header {@code X-PQ-Session}). */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN })
class DefaultModeTest extends TunnelTestSupport {

    @Test
    void happyPathRoundTrip() throws Exception {
        TunnelClient c = connected();
        TunnelClient.Result r = c.call("GET", "/echo?a=1", null, Map.of("Authorization", "Bearer inner", "X-PQ-Session", "spoofed"));
        assertThat(r.outer().statusCode()).isEqualTo(200);
        assertThat(r.outer().headers().firstValue("Content-Type").orElse("")).startsWith("application/octet-stream");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().path("method").asText()).isEqualTo("GET");
        assertThat(r.body().path("uri").asText()).isEqualTo("/echo");
        assertThat(r.body().path("query").asText()).isEqualTo("a=1");
        assertThat(r.body().path("headers").path("authorization").asText()).isEqualTo("Bearer inner");
        // The outer session header does not reach the application.
        assertThat(r.body().path("headers").has("x-pq-session")).isFalse();

        assertThat(c.call("POST", "/echo", Map.of("k", "v"), Map.of()).status()).isEqualTo(200);
    }

    @Test
    void renamedDefaultOpenPathIsServed() throws Exception {
        // The handshake lives at /pq/open now; the old /pq/hello is gone.
        assertThat(client().plain("POST", "/pq/hello", Map.of()).statusCode()).isEqualTo(404);
        assertThat(connected().call("GET", "/echo?ok=1").body().path("query").asText()).isEqualTo("ok=1");
    }

    @Test
    void unknownSuiteIsRenegotiated() throws Exception {
        HttpResponse<byte[]> res = client().hello(new TestKem(Suite.HYBRID_768), List.of("rot13"));
        assertThat(res.statusCode()).isEqualTo(426);
        assertThat(TunnelClient.error(res)).isEqualTo("suite_required");
    }
}
