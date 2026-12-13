package io.veilgate.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HexFormat;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;

/** Values produced by the JavaScript reference (@veilgate-io/core) for chan = 32 × 0x03, sn = 16 × 0x01, cn = 16 × 0x02. */
class ChannelsTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final String OKM = "55bad0c0a4b5e41d1e7d2940e64c8e4203d870968765508c70536b0c5c5ebd59ea80c32fa467f11612342932886e105cc7602d5234eee200d700aa99b51486be";
    private static final String FRAME = "01000868656c6c6f0000000000000000";
    private static final String C2S_2 = "000000000000000228a1d90b9820caff21945a32eed7ca45ce6fb29645b8f22e159f7d2114b10e5d";
    private static final String S2C_2 = "00000000000000022578ebda5ab5dcecaf38b70eec7f83a5af6091cd8300d630363af73ad05a6492";

    private static byte[] fill(int n, int v) { byte[] b = new byte[n]; Arrays.fill(b, (byte) v); return b; }

    private final Channels.Keys keys = Channels.derive(fill(32, 3), fill(16, 1), fill(16, 2));

    @Test
    void matchesTheReference() throws Exception {
        assertThat(HEX.formatHex(HybridKem.concat(keys.c2s(), keys.s2c()))).isEqualTo(OKM);
        byte[] frame = Channels.encodeFrame(Channels.FRAME_TEXT, "hello".getBytes(StandardCharsets.UTF_8), 16);
        assertThat(HEX.formatHex(frame)).isEqualTo(FRAME);
        assertThat(HEX.formatHex(Records.seal(keys.c2s(), 2, Channels.clientAad(), frame))).isEqualTo(C2S_2);
        assertThat(HEX.formatHex(Records.seal(keys.s2c(), 2, Channels.serverAad(), frame))).isEqualTo(S2C_2);
        assertThat(Channels.open(keys.c2s(), 2, Channels.clientAad(), HEX.parseHex(C2S_2))).isEqualTo(frame);
    }

    @Test
    void refusesAnotherCounterDirectionOrNonce() {
        byte[] record = HEX.parseHex(C2S_2);
        assertThatThrownBy(() -> Channels.open(keys.c2s(), 3, Channels.clientAad(), record)).isInstanceOf(GeneralSecurityException.class);
        assertThatThrownBy(() -> Channels.open(keys.s2c(), 2, Channels.clientAad(), record)).isInstanceOf(GeneralSecurityException.class);
        assertThatThrownBy(() -> Channels.open(keys.c2s(), 2, Channels.serverAad(), record)).isInstanceOf(GeneralSecurityException.class);
        Channels.Keys other = Channels.derive(fill(32, 3), fill(16, 9), fill(16, 2));
        assertThatThrownBy(() -> Channels.open(other.c2s(), 2, Channels.clientAad(), record)).isInstanceOf(GeneralSecurityException.class);
        assertThatThrownBy(() -> Channels.derive(fill(32, 3), fill(15, 1), fill(16, 2))).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void framesCarryTypePayloadAndPadding() {
        int[][] cases = {{5, 64, 64}, {5, 0, 8}, {61, 64, 64}, {62, 64, 128}, {0, 16, 16}};
        for (int[] c : cases) {
            byte[] f = Channels.encodeFrame(Channels.FRAME_BINARY, new byte[c[0]], c[1]);
            assertThat(f).hasSize(c[2]);
            Channels.Frame d = Channels.decodeFrame(f);
            assertThat(d.type()).isEqualTo(Channels.FRAME_BINARY);
            assertThat(d.payload()).hasSize(c[0]);
        }
        assertThatThrownBy(() -> Channels.decodeFrame(new byte[] {1, 0})).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Channels.decodeFrame(new byte[] {1, 0, 9, 0})).isInstanceOf(IllegalArgumentException.class);
        byte[] close = Channels.encodeClose(4001, "끝");
        assertThat(Channels.closeCode(close)).isEqualTo(4001);
        assertThat(Channels.closeReason(close)).isEqualTo("끝");
        assertThat(Channels.closeCode(new byte[0])).isEqualTo(1005);
    }

    @Test
    void paddedJsonStillParses() throws Exception {
        byte[] text = "{\"m\":\"GET\",\"p\":\"/users/me\"}".getBytes(StandardCharsets.UTF_8);
        assertThat(Channels.padJson(text, 0)).isSameAs(text);
        byte[] padded = Channels.padJson(text, 256);
        assertThat(padded).hasSize(256);
        assertThat(new ObjectMapper().readTree(padded).get("p").asText()).isEqualTo("/users/me");
        assertThat(Channels.padJson(new byte[256], 256)).hasSize(256);
        assertThat(Channels.padJson(new byte[257], 256)).hasSize(512);
    }
}
