package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TunnelClient;

/** With no outer headers the cookie travels inside the record too, and padding can be switched off. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.outer-headers=",
        "veilgate.pad=0" })
class NoOuterHeadersTest extends TunnelTestSupport {

    @Test
    void cookieInsideAndRecordsAtTheirNaturalLength() throws Exception {
        TunnelClient client = connected();
        TunnelClient.Result r = client.call("GET", "/login");
        assertThat(client.lastHeaders().path("set-cookie").asText()).startsWith("sid=cookie-secret-123");
        assertThat(r.outer().headers().firstValue("set-cookie")).isEmpty();
        int a = client.call("GET", "/size?n=1").outer().body().length;
        int b = client.call("GET", "/size?n=9").outer().body().length;
        assertThat(b - a).isEqualTo(8);
    }
}
