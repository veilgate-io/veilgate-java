package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockFilterConfig;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.veilgate.crypto.Suite;
import io.veilgate.servlet.client.TestKem;
import jakarta.servlet.ServletException;

/** The no-arg constructor + init-params path used by plain web.xml containers (no Spring context). */
class InitParamFilterTest {

    @Test
    void failsClearlyWithoutAToken() {
        assertThatThrownBy(() -> new VeilgateServletFilter().init(new MockFilterConfig()))
                .isInstanceOf(ServletException.class).hasMessageContaining("token");

        MockFilterConfig env = new MockFilterConfig();
        env.addInitParameter("token-env", "VEILGATE_TEST_TOKEN_THAT_IS_NOT_SET");
        assertThatThrownBy(() -> new VeilgateServletFilter().init(env))
                .isInstanceOf(ServletException.class).hasMessageContaining("VEILGATE_TEST_TOKEN_THAT_IS_NOT_SET");

        MockFilterConfig level = new MockFilterConfig();
        level.addInitParameter("token", "t");
        level.addInitParameter("min-level", "7");
        assertThatThrownBy(() -> new VeilgateServletFilter().init(level))
                .isInstanceOf(ServletException.class).hasMessageContaining("min-level");
    }

    @Test
    void servesTheHandshakeAndGuardsProtectedPaths() throws Exception {
        MockFilterConfig config = new MockFilterConfig();
        config.addInitParameter("token", "web-xml-token");
        config.addInitParameter("base-path", "/tunnel/");
        config.addInitParameter("protected-paths", "/admin/**, /pay/*");
        config.addInitParameter("allowed-origins", "https://a.example,https://b.example");
        VeilgateServletFilter filter = new VeilgateServletFilter();
        filter.init(config);

        TestKem kem = new TestKem(Suite.HYBRID_768);
        MockHttpServletRequest hello = new MockHttpServletRequest("POST", "/tunnel/open");
        hello.addHeader("Origin", "https://b.example");
        io.veilgate.crypto.Envelope.Keys envelope = io.veilgate.crypto.Envelope.keys("web-xml-token");
        byte[] sealed = io.veilgate.crypto.Envelope.seal(envelope.c2s(), io.veilgate.crypto.Envelope.requestAad(),
                ("{\"v\":2,\"suites\":[\"hybrid-768\"],\"pk\":\"" + Base64.getEncoder().encodeToString(kem.publicKey()) + "\"}").getBytes());
        hello.setContent(sealed);
        MockHttpServletResponse res = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(hello, res, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(res.getStatus()).isEqualTo(200);
        assertThat(res.getHeader("Access-Control-Allow-Origin")).isEqualTo("https://b.example");
        JsonNode json = new ObjectMapper().readTree(io.veilgate.crypto.Envelope.open(envelope.s2c(),
                io.veilgate.crypto.Envelope.responseAad(sealed), res.getContentAsByteArray()));
        assertThat(json.path("suite").asText()).isEqualTo("hybrid-768");
        assertThat(kem.decapsulate(Base64.getDecoder().decode(json.path("ct").asText()))).hasSize(32);

        MockHttpServletRequest admin = new MockHttpServletRequest("GET", "/admin/users");
        admin.setServletPath("/admin/users");
        MockHttpServletResponse refused = new MockHttpServletResponse();
        MockFilterChain adminChain = new MockFilterChain();
        filter.doFilter(admin, refused, adminChain);
        assertThat(refused.getStatus()).isEqualTo(403);
        assertThat(adminChain.getRequest()).isNull();

        MockHttpServletRequest open = new MockHttpServletRequest("GET", "/public");
        MockFilterChain openChain = new MockFilterChain();
        filter.doFilter(open, new MockHttpServletResponse(), openChain);
        assertThat(openChain.getRequest()).isSameAs(open);
    }

    @Test
    void disabledPassesEverythingThrough() throws Exception {
        MockFilterConfig config = new MockFilterConfig();
        config.addInitParameter("enabled", "false");
        config.addInitParameter("protected-paths", "/admin/**");
        VeilgateServletFilter filter = new VeilgateServletFilter();
        filter.init(config);   // no token needed

        for (String path : new String[] { "/pq/open", "/admin/users" }) {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
            MockFilterChain chain = new MockFilterChain();
            filter.doFilter(request, new MockHttpServletResponse(), chain);
            assertThat(chain.getRequest()).as(path).isSameAs(request);
        }
    }
}
