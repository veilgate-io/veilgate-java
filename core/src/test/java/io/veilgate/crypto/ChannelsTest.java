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
    private static final String OKM = "177bcf0310c3c744a5d92c6f6612a0d8f6e9d5d6cfc50d5238ad8c7d5ef26369974069222d415e53e1ebded54d4c7278b863e87df317fdf3a40b421243e98a03";
    private static final String FRAME = "01000868656c6c6f0000000000000000";
    private static final String C2S_2 = "0000000000000002c84030dd244b1e540ca93cd282376e6c168e76ba7df70350c060300a25af1d4a";
    private static final String S2C_2 = "000000000000000222bdbe2f4415cfa218ad793101475cab5776fd98f1e2c43393b7b15be566cd7d";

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
