package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.veilgate.crypto.Suite;
import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TestKem;
import io.veilgate.servlet.client.TunnelClient;

/**
 * A fully non-default plaintext naming: custom base/open/call paths, a custom session header and
 * fully renamed handshake fields, with {@code min-level=5}. The client is configured to match, and a
 * happy-path round trip plus a 426 renegotiation prove client and server agree on every name.
 */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.base-path=/gw",
        "veilgate.open-path=/handshake",
        "veilgate.call-path=/tunnel",
        "veilgate.session-header=X-Sess",
        "veilgate.min-level=5",
        "veilgate.fields.v=ver",
        "veilgate.fields.suites=algs",
        "veilgate.fields.suite=alg",
        "veilgate.fields.pk=key",
        "veilgate.fields.sid=session",
        "veilgate.fields.ct=cipher" })
class NonDefaultModeTest extends TunnelTestSupport {

    /** A client that speaks the non-default naming of this profile. */
    private TunnelClient custom() {
        return new TunnelClient(base(), "/gw", TOKEN)
                .naming("/handshake", "/tunnel", "X-Sess")
                .fields("ver", "algs", "key", "alg", "session", "cipher");
    }

    @Test
    void happyPathRoundTripWithCustomNaming() throws Exception {
        TunnelClient c = custom().handshake(Suite.HYBRID_1024);
        TunnelClient.Result r = c.call("GET", "/echo?x=1", null, Map.of("Authorization", "Bearer inner"));
        assertThat(r.outer().statusCode()).isEqualTo(200);
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().path("method").asText()).isEqualTo("GET");
        assertThat(r.body().path("query").asText()).isEqualTo("x=1");
        assertThat(r.body().path("headers").path("authorization").asText()).isEqualTo("Bearer inner");

        // Several calls on the one session continue to open.
        assertThat(c.call("POST", "/echo", Map.of("k", "v"), Map.of()).status()).isEqualTo(200);
    }

    @Test
    void renegotiationUsesTheCustomFieldNames() throws Exception {
        // min-level=5: offering only the weaker suite is answered 426, with the chosen suite under the custom field.
        HttpResponse<byte[]> res = custom().hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768"));
        assertThat(res.statusCode()).isEqualTo(426);
        JsonNode json = new ObjectMapper().readTree(res.body());
        assertThat(json.path("error").asText()).isEqualTo("suite_required");   // the error key is never renamed
        assertThat(json.path("alg").asText()).isEqualTo("hybrid-1024");        // the suite field is
        assertThat(json.has("suite")).isFalse();

        // After renegotiating to the stronger suite the tunnel works.
        TunnelClient c = custom().handshake(Suite.HYBRID_1024);
        assertThat(c.call("GET", "/echo?level=5").body().path("query").asText()).isEqualTo("level=5");
    }

    @Test
    void defaultPathsDoNotExistInThisProfile() throws Exception {
        // The renamed endpoints mean the old defaults are not served.
        assertThat(custom().plain("GET", "/pq/open", Map.of()).statusCode()).isEqualTo(404);
        assertThat(custom().plain("POST", "/gw/open", Map.of()).statusCode()).isEqualTo(404);
    }
}
