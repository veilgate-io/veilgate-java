package io.veilgate.servlet;

import org.springframework.boot.test.web.server.LocalServerPort;

import io.veilgate.servlet.client.TunnelClient;

/** Shared by the tests that start the test application on a random port (embedded Tomcat). */
abstract class TunnelTestSupport {
    static final String TOKEN = "test-token-for-the-servlet-filter";

    @LocalServerPort
    int port;

    String base() { return "http://localhost:" + port; }

    TunnelClient client() { return new TunnelClient(base(), TOKEN); }

    TunnelClient connected() throws Exception { return client().handshake(); }
}
