package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.veilgate.crypto.Suite;
import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TestKem;
import io.veilgate.servlet.client.TunnelClient;

/** veilgate.min-level=5: a client that prefers hybrid-768 is told to come back with hybrid-1024. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.min-level=5" })
class MinLevelTest extends TunnelTestSupport {

    @Test
    void renegotiatesToLevel5() throws Exception {
        TestKem level3 = new TestKem(Suite.HYBRID_768);

        // Only the weaker suite on offer.
        assertSuiteRequired(client().hello(level3, List.of("hybrid-768")));
        // Both on offer, but the public key sent belongs to the first preference: resend.
        assertSuiteRequired(client().hello(level3, List.of("hybrid-768", "hybrid-1024")));

        TunnelClient c = client().handshake(Suite.HYBRID_1024);
        TunnelClient.Result r = c.call("GET", "/echo?level=5");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().path("query").asText()).isEqualTo("level=5");
    }

    private static void assertSuiteRequired(HttpResponse<byte[]> res) throws Exception {
        assertThat(res.statusCode()).isEqualTo(426);
        JsonNode json = new ObjectMapper().readTree(res.body());
        assertThat(json.path("error").asText()).isEqualTo("suite_required");
        assertThat(json.path("suite").asText()).isEqualTo("hybrid-1024");
    }
}
