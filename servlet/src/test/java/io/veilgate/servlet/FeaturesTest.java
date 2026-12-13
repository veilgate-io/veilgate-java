package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TunnelClient;

/** Response headers inside the record, padding and token rotation. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.previous-tokens=" + FeaturesTest.OLD_TOKEN })
class FeaturesTest extends TunnelTestSupport {
    static final String OLD_TOKEN = "the-token-before-the-rotation";

    @Test
    void responseHeadersTravelInsideTheRecordAndOnlyTheCookieStaysOutside() throws Exception {
        TunnelClient client = connected();
        TunnelClient.Result r = client.call("GET", "/login");
        assertThat(r.status()).isEqualTo(201);
        assertThat(client.lastHeaders().path("x-request-id").asText()).isEqualTo("req-7f3a");
        assertThat(client.lastHeaders().path("location").asText()).isEqualTo("/account/42");
        assertThat(client.lastHeaders().path("content-type").asText()).startsWith("application/json");
        assertThat(client.lastHeaders().path("x-multi").isArray()).isTrue();
        assertThat(client.lastHeaders().path("x-multi")).hasSize(2);
        assertThat(client.lastHeaders().has("set-cookie")).isFalse();

        HttpResponse<byte[]> outer = r.outer();
        assertThat(outer.headers().firstValue("set-cookie").orElse("")).startsWith("sid=cookie-secret-123").containsIgnoringCase("HttpOnly");
        for (String name : List.of("x-request-id", "location", "x-multi", "etag")) {
            assertThat(outer.headers().firstValue(name)).as(name).isEmpty();
        }
        assertThat(outer.headers().firstValue("content-type")).hasValue("application/octet-stream");
        assertThat(new String(outer.body(), StandardCharsets.ISO_8859_1)).doesNotContain("req-7f3a").doesNotContain("/account/42");
    }

    @Test
    void responsesOfDifferentSizesHaveTheSameLengthOnTheWire() throws Exception {
        TunnelClient client = connected();
        for (int n : new int[] {1, 20, 60}) {
            TunnelClient.Result r = client.call("GET", "/size?n=" + n);
            assertThat(r.body().path("data").asText()).hasSize(n);
            assertThat(r.outer().body()).as("n=%d", n).hasSize(8 + 256 + 16);
        }
        assertThat(client.call("GET", "/size?n=400").outer().body()).hasSize(8 + 512 + 16);
    }

    @Test
    void aClientHoldingThePreviousTokenIsStillServed() throws Exception {
        for (String token : List.of(TOKEN, OLD_TOKEN)) {
            TunnelClient client = new TunnelClient(base(), token).handshake();
            for (int i = 0; i < 3; i++) assertThat(client.call("GET", "/echo").status()).as(token).isEqualTo(200);
        }
        TunnelClient older = new TunnelClient(base(), "a-token-that-was-retired-long-ago").handshake();
        HttpResponse<byte[]> res = older.send(older.seal("GET", "/echo", null, Map.of()));
        assertThat(res.statusCode()).isEqualTo(401);
        assertThat(TunnelClient.error(res)).isEqualTo("unauthorized");
        // Every pending key set of that handshake was burned.
        HttpResponse<byte[]> again = older.send(older.seal("GET", "/echo", null, Map.of()));
        assertThat(TunnelClient.error(again)).isEqualTo("pq_session");
    }
}
