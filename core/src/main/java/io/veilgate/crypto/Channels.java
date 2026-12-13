package io.veilgate.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * Spec §13 channels: a WebSocket carried inside the tunnel.
 *
 * <pre>
 * keys    okm = HKDF-SHA256(ikm = chan, salt = sn ‖ cn, info = "veilgate v1 ws", 64)
 *         c2s = okm[0..32)   s2c = okm[32..64)
 * record  as in §3; AAD "wsc" (client → server) or "wss" (server → client). Counters start at 1
 *         and go up by exactly 1 per record.
 * frame   type(1) ‖ padLength(2) ‖ payload ‖ padLength zero bytes   (every record after the first)
 * </pre>
 */
public final class Channels {
    /** Length of the two connection nonces, {@code sn} (server) and {@code cn} (client). */
    public static final int NONCE = 16;
    public static final int FRAME_TEXT = 1, FRAME_BINARY = 2, FRAME_CLOSE = 3;
    /** Close codes the server uses on the outer WebSocket. */
    public static final int CLOSE_BAD_FRAME = 4400, CLOSE_SESSION = 4401, CLOSE_UNAUTHORIZED = 4403,
            CLOSE_LOCKED = 4429, CLOSE_UPSTREAM = 4502;
    /** Default padding block in bytes. */
    public static final int DEFAULT_PAD = 256;

    private static final byte[] INFO = "veilgate v1 ws".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] WSC = "wsc".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] WSS = "wss".getBytes(StandardCharsets.US_ASCII);

    private Channels() {}

    /** The record keys of one WebSocket connection. */
    public record Keys(byte[] c2s, byte[] s2c) {}

    /** A decoded frame. */
    public record Frame(int type, byte[] payload) {}

    /** AAD of client → server channel records. */
    public static byte[] clientAad() { return WSC.clone(); }

    /** AAD of server → client channel records. */
    public static byte[] serverAad() { return WSS.clone(); }

    /** Keys of one connection, from the session's {@code chan} secret and the nonces both sides contributed. */
    public static Keys derive(byte[] chan, byte[] serverNonce, byte[] clientNonce) {
        if (serverNonce.length != NONCE || clientNonce.length != NONCE) throw new IllegalArgumentException("bad channel nonce");
        try {
            byte[] okm = KeySchedule.hkdf(chan, HybridKem.concat(serverNonce, clientNonce), INFO, 64);
            return new Keys(Arrays.copyOfRange(okm, 0, 32), Arrays.copyOfRange(okm, 32, 64));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Open a channel record, which must carry exactly the expected counter. */
    public static byte[] open(byte[] key, long counter, byte[] aad, byte[] record) throws GeneralSecurityException {
        if (record.length < Records.MIN_LENGTH || Records.counter(record) != counter) {
            throw new GeneralSecurityException("unexpected channel counter");
        }
        return Records.open(key, aad, record);
    }

    /** {@code type ‖ padLength ‖ payload ‖ zeros}, padded to a multiple of {@code block} bytes (≤ 1: no padding). */
    public static byte[] encodeFrame(int type, byte[] payload, int block) {
        int body = 3 + payload.length;
        int pad = block > 1 ? Math.min(65535, (block - body % block) % block) : 0;
        byte[] out = new byte[body + pad];
        out[0] = (byte) type;
        out[1] = (byte) (pad >> 8);
        out[2] = (byte) pad;
        System.arraycopy(payload, 0, out, 3, payload.length);
        return out;
    }

    /** @throws IllegalArgumentException on a malformed frame */
    public static Frame decodeFrame(byte[] plain) {
        if (plain.length < 3) throw new IllegalArgumentException("frame too short");
        int pad = ((plain[1] & 0xff) << 8) | (plain[2] & 0xff);
        if (3 + pad > plain.length) throw new IllegalArgumentException("bad frame padding");
        return new Frame(plain[0] & 0xff, Arrays.copyOfRange(plain, 3, plain.length - pad));
    }

    /** Payload of a close frame: {@code code(2) ‖ reason}. */
    public static byte[] encodeClose(int code, String reason) {
        byte[] text = (reason == null ? "" : reason).getBytes(StandardCharsets.UTF_8);
        return ByteBuffer.allocate(2 + text.length).putShort((short) code).put(text).array();
    }

    /** Close code of a close frame payload; 1005 (no status) when it carries none. */
    public static int closeCode(byte[] payload) {
        return payload.length < 2 ? 1005 : ((payload[0] & 0xff) << 8) | (payload[1] & 0xff);
    }

    /** Close reason of a close frame payload. */
    public static String closeReason(byte[] payload) {
        return payload.length <= 2 ? "" : new String(payload, 2, payload.length - 2, StandardCharsets.UTF_8);
    }

    /**
     * Pad a JSON text with trailing spaces to a multiple of {@code block} bytes, so the length of a
     * record shows only which block its message falls in. Trailing whitespace is part of a JSON
     * text (RFC 8259 §2), so every receiver parses it as before. {@code block} ≤ 1: unchanged.
     */
    public static byte[] padJson(byte[] text, int block) {
        if (block <= 1 || text.length % block == 0) return text;
        byte[] out = Arrays.copyOf(text, (text.length / block + 1) * block);
        Arrays.fill(out, text.length, out.length, (byte) ' ');
        return out;
    }
}
