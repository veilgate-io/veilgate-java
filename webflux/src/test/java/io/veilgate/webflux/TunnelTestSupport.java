package io.veilgate.webflux;

import org.springframework.boot.test.web.server.LocalServerPort;

import io.veilgate.webflux.client.TunnelClient;

/** Shared by the tests that start the reactive test application on a random port (embedded Netty). */
abstract class TunnelTestSupport {
    static final String TOKEN = "test-token-for-the-webflux-filter";

    @LocalServerPort
    int port;

    String base() { return "http://localhost:" + port; }

    TunnelClient client() { return new TunnelClient(base(), TOKEN); }

    TunnelClient connected() throws Exception { return client().handshake(); }
}
