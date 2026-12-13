package io.veilgate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import io.veilgate.crypto.HybridKem;
import io.veilgate.crypto.KeySchedule;
import io.veilgate.crypto.Records;
import io.veilgate.crypto.Suite;

/** Known-answer vectors produced by the JS client code (vectors/gen-vectors.mjs in the veilgate spec repository). */
class InteropVectorsTest {
    private static final HexFormat HEX = HexFormat.of();
    private static JsonNode root;

    static Stream<JsonNode> suites() throws Exception {
        try (InputStream in = InteropVectorsTest.class.getResourceAsStream("/vectors.json")) {
            root = new ObjectMapper().readTree(in);
        }
        return Stream.iterate(0, i -> i + 1).limit(root.get("suites").size()).map(i -> root.get("suites").get(i));
    }

    @ParameterizedTest
    @MethodSource("suites")
    void keyScheduleMatchesJs(JsonNode v) {
        Suite suite = Suite.byId(v.get("id").asText()).orElseThrow();
        KeySchedule.Keys keys = keys(suite, v);
        byte[] okm = HEX.parseHex(v.get("okm").asText());
        assertThat(HEX.formatHex(keys.c2s()) + HEX.formatHex(keys.s2c()) + HEX.formatHex(keys.chan())).isEqualTo(HEX.formatHex(okm));
    }

    @ParameterizedTest
    @MethodSource("suites")
    void opensTheRequestRecordJsSealed(JsonNode v) throws Exception {
        KeySchedule.Keys keys = keys(Suite.byId(v.get("id").asText()).orElseThrow(), v);
        byte[] record = HEX.parseHex(v.get("requestRecord").asText());
        assertThat(Records.counter(record)).isEqualTo(v.get("requestCounter").asLong());
        byte[] plain = Records.open(keys.c2s(), Records.requestAad(), record);
        assertThat(new String(plain, StandardCharsets.UTF_8)).isEqualTo(v.get("requestPlain").asText());

        record[record.length - 1] ^= 1;   // one flipped bit must not authenticate
        assertThatThrownBy(() -> Records.open(keys.c2s(), Records.requestAad(), record)).isInstanceOf(GeneralSecurityException.class);
    }

    @ParameterizedTest
    @MethodSource("suites")
    void sealsTheSameResponseRecordAsJs(JsonNode v) {
        KeySchedule.Keys keys = keys(Suite.byId(v.get("id").asText()).orElseThrow(), v);
        byte[] record = Records.seal(keys.s2c(), v.get("responseCounter").asLong(),
                Records.responseAad(v.get("requestCounter").asLong()), v.get("responsePlain").asText().getBytes(StandardCharsets.UTF_8));
        assertThat(HEX.formatHex(record)).isEqualTo(v.get("responseRecord").asText());
    }

    @ParameterizedTest
    @MethodSource("suites")
    void encapsulatesToAJsPublicKey(JsonNode v) {
        Suite suite = Suite.byId(v.get("id").asText()).orElseThrow();
        byte[] pk = HEX.parseHex(v.get("pk").asText());
        HybridKem.Encapsulation enc = new HybridKem(new SecureRandom()).encapsulate(suite, pk);
        assertThat(enc.cipherText()).hasSize(suite.cipherTextLength());
        assertThat(enc.sharedSecret()).hasSize(32);

        pk[pk.length - 1] ^= 1;
        byte[] truncated = java.util.Arrays.copyOf(pk, pk.length - 1);
        assertThatThrownBy(() -> new HybridKem(new SecureRandom()).encapsulate(suite, truncated)).isInstanceOf(IllegalArgumentException.class);
    }

    private static KeySchedule.Keys keys(Suite suite, JsonNode v) {
        return KeySchedule.derive(suite, HEX.parseHex(v.get("ss").asText()), root.get("token").asText(),
                HEX.parseHex(v.get("pk").asText()), HEX.parseHex(v.get("ct").asText()));
    }
}
