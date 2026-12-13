package io.veilgate.webflux;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.webflux.app.TestApp;
import io.veilgate.webflux.client.TunnelClient;

/** Response headers inside the record, padding and token rotation. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.previous-tokens=" + FeaturesTest.OLD_TOKEN,
        "veilgate.compress=/rows/**" })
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
        assertThat(client.lastHeaders().path("x-multi")).hasSize(2);
        assertThat(client.lastHeaders().has("set-cookie")).isFalse();

        HttpResponse<byte[]> outer = r.outer();
        assertThat(outer.headers().firstValue("set-cookie").orElse("")).startsWith("sid=cookie-secret-123");
        for (String name : List.of("x-request-id", "location", "x-multi")) {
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
        // The handshake is sealed with the token: a retired one is refused there.
        HttpResponse<byte[]> res = new TunnelClient(base(), "a-token-that-was-retired-long-ago")
                .hello(new io.veilgate.webflux.client.TestKem(io.veilgate.crypto.Suite.HYBRID_768), List.of("hybrid-768"));
        assertThat(res.statusCode()).isEqualTo(401);
        assertThat(TunnelClient.error(res)).isEqualTo("unauthorized");
    }

    @Test
    void theHandshakeIsSealedAndShowsNoFieldOrSuite() throws Exception {
        TunnelClient client = connected();
        String seen = new String(client.lastOpenRequest(), StandardCharsets.ISO_8859_1) + new String(client.lastOpenResponse(), StandardCharsets.ISO_8859_1);
        for (String word : List.of("suites", "hybrid", "\"pk\"", "\"sid\"", "\"ct\"")) assertThat(seen).doesNotContain(word);
        assertThat((client.lastOpenResponse().length - 12 - 16) % 256).as("the answer is padded to a block").isZero();
    }

    @Test
    void aDownloadArrivesByteForByteAndUploadsReachTheApplicationUnchanged() throws Exception {
        TunnelClient client = connected();
        TunnelClient.Result r = client.call("GET", "/file");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.raw()).isEqualTo(TestApp.FILE);
        assertThat(client.lastHeaders().path("content-type").asText()).isEqualTo("image/png");
        assertThat(client.call("GET", "/echo").raw()).as("JSON still travels as a value").isNull();

        byte[] file = new byte[200_000];
        new java.util.Random(3).nextBytes(file);
        String boundary = "----veilgate-test-boundary";
        java.io.ByteArrayOutputStream form = new java.io.ByteArrayOutputStream();
        form.write(("--" + boundary + "\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\n보고서\r\n").getBytes(StandardCharsets.UTF_8));
        form.write(("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\nContent-Type: application/pdf\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        form.write(file);
        form.write(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
        TunnelClient.Result multi = client.upload("POST", "/upload", form.toByteArray(), Map.of("Content-Type", "multipart/form-data; boundary=" + boundary));
        assertThat(multi.status()).as(String.valueOf(multi.body())).isEqualTo(200);
        assertThat(multi.body().path("title").asText()).isEqualTo("보고서");
        assertThat(multi.body().path("name").asText()).isEqualTo("report.pdf");
        assertThat(multi.body().path("sha").asText()).isEqualTo(TestApp.sha(file));

        TunnelClient.Result raw = client.upload("POST", "/blob", file, Map.of("Content-Type", "application/zip"));
        assertThat(raw.body().path("type").asText()).isEqualTo("application/zip");
        assertThat(raw.body().path("sha").asText()).isEqualTo(TestApp.sha(file));
    }

    @Test
    void declaredPathsAreCompressedForClientsThatAskForIt() throws Exception {
        TunnelClient plain = connected();
        TunnelClient zipping = connected().acceptCompressed();
        TunnelClient.Result big = plain.call("GET", "/rows/all");
        TunnelClient.Result small = zipping.call("GET", "/rows/all");
        assertThat(small.body()).isEqualTo(big.body());
        assertThat(small.outer().body().length * 4).isLessThan(big.outer().body().length);
    }
}
