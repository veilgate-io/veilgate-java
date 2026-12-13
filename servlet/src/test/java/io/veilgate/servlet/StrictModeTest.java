package io.veilgate.servlet;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;

import io.veilgate.crypto.Suite;
import io.veilgate.servlet.app.TestApp;
import io.veilgate.servlet.client.TestKem;
import io.veilgate.servlet.client.TunnelClient;

/** {@code inherit-headers=false} and {@code error-codes=false}: nothing of the outer request, and no error text. */
@SpringBootTest(classes = TestApp.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "veilgate.token=" + TunnelTestSupport.TOKEN,
        "veilgate.inherit-headers=false",
        "veilgate.error-codes=false" })
class StrictModeTest extends TunnelTestSupport {

    @Test
    void theApplicationSeesOnlyWhatTravelledInsideTheRecord() throws Exception {
        TunnelClient client = connected();
        byte[] record = client.seal("GET", "/seen", null, Map.of("Authorization", "Bearer in-record"));
        byte[] id = java.util.Base64.getUrlDecoder().decode(client.sid());
        byte[] body = new byte[id.length + record.length];
        System.arraycopy(id, 0, body, 0, id.length);
        System.arraycopy(record, 0, body, id.length, record.length);
        // The outer request carries a cookie and a custom header; neither may reach the application.
        HttpResponse<byte[]> outer = client.post(client.callSegment(), body,
                Map.of("Content-Type", "application/octet-stream", "Cookie", "outer=1", "X-Outer", "yes"));
        assertThat(outer.statusCode()).isEqualTo(200);
        TunnelClient.Result seen = client.call("GET", "/seen", null, Map.of("Authorization", "Bearer in-record"));
        assertThat(seen.body().path("authorization").asText()).isEqualTo("Bearer in-record");
        assertThat(seen.body().has("host")).isTrue();
        assertThat(seen.body().has("cookie")).isFalse();
        assertThat(seen.body().has("user-agent")).isFalse();
        List<String> names = new java.util.ArrayList<>();
        seen.body().fieldNames().forEachRemaining(names::add);
        assertThat(names).containsExactlyInAnyOrder("authorization", "host");
    }

    @Test
    void refusalsCarryNoBody() throws Exception {
        TunnelClient client = connected();
        byte[] record = client.seal("GET", "/echo", null, Map.of());
        assertThat(client.send(record).statusCode()).isEqualTo(200);
        HttpResponse<byte[]> replay = client.send(record);
        assertThat(replay.statusCode()).isEqualTo(409);
        assertThat(replay.body()).isEmpty();
        HttpResponse<byte[]> wrong = new TunnelClient(base(), "not-the-token").hello(new TestKem(Suite.HYBRID_768), List.of("hybrid-768"));
        assertThat(wrong.statusCode()).isEqualTo(401);
        assertThat(wrong.body()).isEmpty();
    }
}
