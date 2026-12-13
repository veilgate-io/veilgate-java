package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import com.fasterxml.jackson.databind.JsonNode;

import io.veilgate.crypto.Suite;
import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TestKem;
import io.veilgate.servlet.client.TunnelClient;

/** Default mode: the filter chain continues with the restored request (Spring MVC behind one DispatcherServlet). */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.protected-paths=/secret/**",
        "veilgate.cors.allowed-origins=https://app.example",
        "veilgate.max-body-size=65536" })
class ChainModeTest extends TunnelTestSupport {

    @Test
    void getWithQueryAndHeaders() throws Exception {
        TunnelClient.Result r = connected().call("GET", "/echo?a=1&b=two%20words&a=3", null,
                Map.of("Authorization", "Bearer inner", "X-Custom", "yes", "X-PQ-Session", "spoofed", "Accept-Encoding", "gzip"));

        assertThat(r.outer().statusCode()).isEqualTo(200);
        assertThat(r.outer().headers().firstValue("Content-Type").orElse("")).startsWith("application/octet-stream");
        assertThat(r.outer().headers().firstValue("Cache-Control")).contains("no-store");
        assertThat(r.status()).isEqualTo(200);
        JsonNode b = r.body();
        assertThat(b.path("method").asText()).isEqualTo("GET");
        assertThat(b.path("uri").asText()).isEqualTo("/echo");
        assertThat(b.path("query").asText()).isEqualTo("a=1&b=two%20words&a=3");
        assertThat(b.path("params").path("a")).hasSize(2);
        assertThat(b.path("params").path("b").path(0).asText()).isEqualTo("two words");
        assertThat(b.path("headers").path("authorization").asText()).isEqualTo("Bearer inner");
        assertThat(b.path("headers").path("x-custom").asText()).isEqualTo("yes");
        // Outer-hop headers do not reach the application, neither the real ones nor inner attempts to set them.
        assertThat(b.path("headers").has("accept-encoding")).isFalse();
        assertThat(b.path("headers").has("content-type")).isFalse();
        assertThat(b.path("body").isNull()).isTrue();
        assertThat(b.path("dispatcher").asText()).isEqualTo("REQUEST");
    }

    @Test
    void postWithJsonBody() throws Exception {
        TunnelClient.Result r = connected().call("POST", "/echo", Map.of("name", "värde", "n", 7), Map.of());

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().path("method").asText()).isEqualTo("POST");
        assertThat(r.body().path("headers").path("content-type").asText()).isEqualTo("application/json");
        String body = r.body().path("body").asText();
        assertThat(r.body().path("headers").path("content-length").asInt()).isEqualTo(body.getBytes(StandardCharsets.UTF_8).length);
        assertThat(new com.fasterxml.jackson.databind.ObjectMapper().readTree(body).path("name").asText()).isEqualTo("värde");
    }

    @Test
    void severalCallsOnOneSession() throws Exception {
        TunnelClient c = connected();
        for (int i = 0; i < 5; i++) {
            assertThat(c.call("PUT", "/echo?i=" + i, List.of(i), Map.of()).body().path("query").asText()).isEqualTo("i=" + i);
        }
    }

    @Test
    void textTravelsAsAString() throws Exception {
        TunnelClient c = connected();
        TunnelClient.Result text = c.call("GET", "/text");
        assertThat(text.status()).isEqualTo(200);
        assertThat(text.body().isTextual()).isTrue();
        assertThat(text.body().asText()).isEqualTo("hello wörld");
        // Text that merely starts like JSON stays text.
        assertThat(c.call("GET", "/apples").body().asText()).isEqualTo("12 apples");
    }

    @Test
    void emptyResponseAndCustomStatus() throws Exception {
        TunnelClient c = connected();
        TunnelClient.Result none = c.call("DELETE", "/nothing");
        assertThat(none.status()).isEqualTo(204);
        assertThat(none.body()).isNull();

        TunnelClient.Result teapot = c.call("POST", "/teapot", Map.of("k", "v"), Map.of());
        assertThat(teapot.status()).isEqualTo(418);
        assertThat(teapot.body().path("got").path("k").asText()).isEqualTo("v");
        assertThat(teapot.outer().headers().firstValue("ETag")).isEmpty();
    }

    @Test
    void unknownPathIsA404InsideTheTunnel() throws Exception {
        TunnelClient.Result r = connected().call("GET", "/no/such/thing");
        assertThat(r.outer().statusCode()).isEqualTo(200);
        assertThat(r.status()).isEqualTo(404);
    }

    @Test
    void asyncHandlers() throws Exception {
        TunnelClient c = connected();
        TunnelClient.Result callable = c.call("GET", "/async/callable?name=veil");
        assertThat(callable.status()).isEqualTo(200);
        assertThat(callable.body().path("async").asText()).isEqualTo("callable");
        assertThat(callable.body().path("name").asText()).isEqualTo("veil");

        TunnelClient.Result deferred = c.call("GET", "/async/deferred");
        assertThat(deferred.status()).isEqualTo(200);
        assertThat(deferred.body().path("async").asText()).isEqualTo("deferred");
    }

    @Test
    void aThrowingHandlerIsASealed500() throws Exception {
        TunnelClient c = connected();
        TunnelClient.Result r = c.call("GET", "/boom");
        assertThat(r.outer().statusCode()).isEqualTo(200);
        assertThat(r.status()).isEqualTo(500);
        assertThat(r.body().path("error").asText()).isEqualTo("Internal Server Error");
        assertThat(c.call("GET", "/echo").status()).isEqualTo(200);   // the session survives
    }

    @Test
    void badInnerRequestIsASealed400() throws Exception {
        TunnelClient c = connected();
        assertThat(c.call("GET", "/echo/../secret/data").status()).isEqualTo(400);
        assertThat(c.call("GET", "//evil.example/x").status()).isEqualTo(400);
        assertThat(c.call("TRACE", "/echo").status()).isEqualTo(400);
        assertThat(c.call("GET", "/echo%zz").status()).isEqualTo(400);
    }

    @Test
    void replayIsRejected() throws Exception {
        TunnelClient c = connected();
        byte[] record = c.seal("GET", "/echo", null, Map.of());
        assertThat(c.send(record).statusCode()).isEqualTo(200);
        HttpResponse<byte[]> again = c.send(record);
        assertThat(again.statusCode()).isEqualTo(409);
        assertThat(TunnelClient.error(again)).isEqualTo("pq_replay");
        assertThat(again.headers().firstValue("Content-Type").orElse("")).startsWith("application/json");
    }

    @Test
    void sessionErrors() throws Exception {
        TunnelClient c = connected();
        HttpResponse<byte[]> noHeader = c.post("/call", new byte[40], Map.of("Content-Type", "application/octet-stream"));
        assertThat(noHeader.statusCode()).isEqualTo(401);
        assertThat(TunnelClient.error(noHeader)).isEqualTo("pq_session");

        HttpResponse<byte[]> unknown = c.post("/call", new byte[40], Map.of("X-PQ-Session", "AAAAAAAAAAAAAAAAAAAAAA"));
        assertThat(unknown.statusCode()).isEqualTo(401);
        assertThat(TunnelClient.error(unknown)).isEqualTo("pq_session");

        HttpResponse<byte[]> tooShort = c.send(new byte[10]);
        assertThat(tooShort.statusCode()).isEqualTo(400);
        assertThat(TunnelClient.error(tooShort)).isEqualTo("bad_request");

        HttpResponse<byte[]> tooLarge = c.send(new byte[65536 + 25]);
        assertThat(tooLarge.statusCode()).isEqualTo(413);
        assertThat(TunnelClient.error(tooLarge)).isEqualTo("too_large");
    }

    @Test
    void helloErrors() throws Exception {
        TunnelClient c = client();
        Map<String, String> json = Map.of("Content-Type", "application/json");
        HttpResponse<byte[]> garbage = c.post(c.openSegment(), "nope".getBytes(StandardCharsets.UTF_8), json);
        assertThat(garbage.statusCode()).isEqualTo(400);
        assertThat(TunnelClient.error(garbage)).isEqualTo("bad_request");

        // A handshake that is not sealed with the token is refused like a wrong token: nothing is parsed.
        HttpResponse<byte[]> unsealed = c.post(c.openSegment(), "{\"v\":2,\"suites\":[\"hybrid-768\"],\"pk\":\"AAAA\"}".getBytes(StandardCharsets.UTF_8), json);
        assertThat(unsealed.statusCode()).isEqualTo(401);
        assertThat(TunnelClient.error(unsealed)).isEqualTo("unauthorized");

        assertThat(c.openWith("{\"v\":2,\"suites\":[\"hybrid-768\"],\"pk\":\"AAAA\"}").statusCode()).as("short key").isEqualTo(400);
        assertThat(c.openWith("{\"v\":1,\"suites\":[\"hybrid-768\"]}").statusCode()).as("old version").isEqualTo(400);
        assertThat(c.openWith("not json").statusCode()).isEqualTo(400);

        HttpResponse<byte[]> unknownSuite = c.hello(new TestKem(Suite.HYBRID_768), List.of("rot13"));
        assertThat(unknownSuite.statusCode()).isEqualTo(426);
        assertThat(TunnelClient.error(unknownSuite)).isEqualTo("suite_required");

        HttpResponse<byte[]> tooLarge = c.post(c.openSegment(), new byte[16 * 1024 + 1], json);
        assertThat(tooLarge.statusCode()).isEqualTo(413);
        assertThat(TunnelClient.error(tooLarge)).isEqualTo("too_large");

        assertThat(c.plain("GET", "/pq/open", Map.of()).statusCode()).isEqualTo(405);
    }

    @Test
    void level5SuiteWorksWhenTheClientPrefersIt() throws Exception {
        TunnelClient c = client().handshake(Suite.HYBRID_1024);
        assertThat(c.call("GET", "/echo?x=1").body().path("query").asText()).isEqualTo("x=1");
    }

    @Test
    void protectedPathNeedsTheTunnel() throws Exception {
        TunnelClient c = connected();
        HttpResponse<String> plain = c.plain("GET", "/secret/data", Map.of());
        assertThat(plain.statusCode()).isEqualTo(403);
        assertThat(plain.body()).as("a bare 403: nothing says why").isEmpty();
        assertThat(c.plain("GET", "/secret/%64ata", Map.of()).statusCode()).isEqualTo(403);

        TunnelClient.Result r = c.call("GET", "/secret/data");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().path("secret").asInt()).isEqualTo(42);

        // Everything else stays reachable in plaintext.
        HttpResponse<String> open = c.plain("GET", "/echo?p=1", Map.of());
        assertThat(open.statusCode()).isEqualTo(200);
        assertThat(open.body()).contains("\"query\":\"p=1\"");
    }

    @Test
    void corsAndPreflight() throws Exception {
        TunnelClient c = client();
        HttpResponse<String> preflight = c.plain("OPTIONS", "/pq/call",
                Map.of("Origin", "https://app.example", "Access-Control-Request-Method", "POST"));
        assertThat(preflight.statusCode()).isEqualTo(204);
        assertThat(preflight.headers().firstValue("Access-Control-Allow-Origin")).contains("https://app.example");
        assertThat(preflight.headers().firstValue("Access-Control-Allow-Methods")).contains("POST");
        assertThat(preflight.headers().firstValue("Access-Control-Allow-Headers").orElse("")).isEqualTo("Content-Type");

        HttpResponse<String> other = c.plain("OPTIONS", "/pq/call", Map.of("Origin", "https://evil.example"));
        assertThat(other.headers().firstValue("Access-Control-Allow-Origin")).isEmpty();

        HttpResponse<byte[]> hello = c.post(c.openSegment(), "{}".getBytes(StandardCharsets.UTF_8), Map.of("Origin", "https://app.example"));
        assertThat(hello.headers().firstValue("Access-Control-Allow-Origin")).contains("https://app.example");
    }
}
