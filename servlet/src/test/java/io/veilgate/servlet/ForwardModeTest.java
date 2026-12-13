package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TunnelClient;

/** veilgate.servlet.forward=true: the container maps the restored request to a servlet again. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.servlet.forward=true",
        "veilgate.protected-paths=/secret/**" })
class ForwardModeTest extends TunnelTestSupport {

    @Test
    void getWithQueryAndHeaders() throws Exception {
        TunnelClient.Result r = connected().call("GET", "/echo?a=1&b=two%20words", null, Map.of("Authorization", "Bearer inner"));

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().path("method").asText()).isEqualTo("GET");
        assertThat(r.body().path("uri").asText()).isEqualTo("/echo");
        assertThat(r.body().path("query").asText()).isEqualTo("a=1&b=two%20words");
        assertThat(r.body().path("params").path("b").path(0).asText()).isEqualTo("two words");
        assertThat(r.body().path("headers").path("authorization").asText()).isEqualTo("Bearer inner");
        assertThat(r.body().path("headers").has("x-pq-session")).isFalse();
        assertThat(r.body().path("dispatcher").asText()).isEqualTo("FORWARD");
    }

    @Test
    void postWithJsonBody() throws Exception {
        TunnelClient.Result r = connected().call("POST", "/teapot", Map.of("k", "v"), Map.of());
        assertThat(r.status()).isEqualTo(418);
        assertThat(r.body().path("got").path("k").asText()).isEqualTo("v");
    }

    @Test
    void reachesAnotherServlet() throws Exception {
        TunnelClient.Result r = connected().call("GET", "/raw/item/7?q=find");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body().path("servlet").asText()).isEqualTo("raw");
        assertThat(r.body().path("servletPath").asText()).isEqualTo("/raw");
        assertThat(r.body().path("pathInfo").asText()).isEqualTo("/item/7");
        assertThat(r.body().path("q").asText()).isEqualTo("find");
    }

    @Test
    void asyncHandlers() throws Exception {
        TunnelClient c = connected();
        TunnelClient.Result callable = c.call("GET", "/async/callable?name=veil");   // ends with AsyncContext.dispatch()
        assertThat(callable.status()).isEqualTo(200);
        assertThat(callable.body().path("name").asText()).isEqualTo("veil");

        TunnelClient.Result deferred = c.call("GET", "/async/deferred");
        assertThat(deferred.body().path("async").asText()).isEqualTo("deferred");

        TunnelClient.Result raw = c.call("GET", "/raw/async?q=later");                // ends with AsyncContext.complete()
        assertThat(raw.status()).isEqualTo(200);
        assertThat(raw.body().path("pathInfo").asText()).isEqualTo("/async");
        assertThat(raw.body().path("q").asText()).isEqualTo("later");
    }

    @Test
    void errorsStayInsideTheTunnel() throws Exception {
        TunnelClient c = connected();
        assertThat(c.call("GET", "/boom").status()).isEqualTo(500);
        assertThat(c.call("GET", "/no/such/thing").status()).isEqualTo(404);
        assertThat(c.call("DELETE", "/nothing").status()).isEqualTo(204);
    }

    @Test
    void protectedPathNeedsTheTunnel() throws Exception {
        TunnelClient c = connected();
        assertThat(c.plain("GET", "/secret/data", Map.of()).statusCode()).isEqualTo(403);
        assertThat(c.call("GET", "/secret/data").body().path("secret").asInt()).isEqualTo(42);
    }
}
