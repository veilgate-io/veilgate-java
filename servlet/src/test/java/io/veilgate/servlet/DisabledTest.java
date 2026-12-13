package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;

import io.veilgate.crypto.Suite;
import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TestKem;

/** veilgate.enabled=false: no filter, no endpoints, protected paths open, and no token needed. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.enabled=false",
        "veilgate.protected-paths=/secret/**" })
class DisabledTest extends TunnelTestSupport {

    @Autowired
    ApplicationContext context;

    @Test
    void nothingIsRegistered() {
        assertThat(context.getBeanNamesForType(VeilgateServletFilter.class)).isEmpty();
        assertThat(context.containsBean(VeilgateServletAutoConfiguration.REGISTRATION_BEAN_NAME)).isFalse();
    }

    @Test
    void noEndpointsAndProtectedPathIsOpen() throws Exception {
        HttpResponse<byte[]> hello = client().hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768"));
        assertThat(hello.statusCode()).isEqualTo(404);
        assertThat(client().post("/call", new byte[40], Map.of("X-PQ-Session", "x")).statusCode()).isEqualTo(404);

        HttpResponse<String> secret = client().plain("GET", "/secret/data", Map.of());
        assertThat(secret.statusCode()).isEqualTo(200);
        assertThat(secret.body()).contains("42");
    }
}
