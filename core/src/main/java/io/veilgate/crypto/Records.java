package io.veilgate.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Spec §3 records: {@code counter(8, BE) ‖ AES-256-GCM(ciphertext ‖ tag(16))}, nonce = {@code 0x00000000 ‖ counter}.
 */
public final class Records {
    public static final int TAG = 16;
    public static final int MIN_LENGTH = 8 + TAG;
    private static final byte[] REQ = "req".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RES = "res".getBytes(StandardCharsets.US_ASCII);

    private Records() {}

    /** AAD of a request record. */
    public static byte[] requestAad() { return REQ.clone(); }

    /** AAD of a response record: {@code "res" ‖ requestCounter(8, BE)} — binds the response to its request. */
    public static byte[] responseAad(long requestCounter) {
        return ByteBuffer.allocate(RES.length + 8).put(RES).putLong(requestCounter).array();
    }

    /** Counter carried in the first 8 bytes of a record. */
    public static long counter(byte[] record) { return ByteBuffer.wrap(record).getLong(); }

    public static byte[] seal(byte[] key, long counter, byte[] aad, byte[] plain) {
        try {
            Cipher c = cipher(Cipher.ENCRYPT_MODE, key, counter, aad);
            byte[] sealed = c.doFinal(plain);
            return ByteBuffer.allocate(8 + sealed.length).putLong(counter).put(sealed).array();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** @throws GeneralSecurityException if the record does not authenticate (wrong key/token, tampering). */
    public static byte[] open(byte[] key, byte[] aad, byte[] record) throws GeneralSecurityException {
        if (record.length < MIN_LENGTH) throw new GeneralSecurityException("record too short");
        Cipher c = cipher(Cipher.DECRYPT_MODE, key, counter(record), aad);
        return c.doFinal(record, 8, record.length - 8);
    }

    /** A record plaintext: the JSON head, and the body when it travels as raw bytes ({@code null} otherwise). */
    public record Message(byte[] head, byte[] body) {}

    /** How a body travels: as a JSON value, as a JSON string, or as raw bytes behind the head. */
    public enum BodyKind { JSON, TEXT, BYTES }

    /**
     * Spec §5.2: a message whose body is raw bytes (a file, a multipart form) is the frame
     * {@code 0x01 ‖ headLength(4, BE) ‖ bodyLength(4, BE) ‖ head JSON ‖ body}. A JSON text never
     * starts with 0x01, so the receiver can tell.
     */
    public static byte[] frame(byte[] head, byte[] body) {
        return ByteBuffer.allocate(9 + head.length + body.length).put((byte) 1).putInt(head.length).putInt(body.length)
                .put(head).put(body).array();
    }

    /** @throws IllegalArgumentException when the plaintext is a frame with impossible lengths */
    public static Message message(byte[] plain) {
        if (plain.length == 0 || plain[0] != 1) return new Message(plain, null);
        if (plain.length < 9) throw new IllegalArgumentException("bad frame");
        ByteBuffer b = ByteBuffer.wrap(plain, 1, 8);
        int head = b.getInt(), body = b.getInt();
        if (head < 0 || body < 0 || 9L + head + body > plain.length) throw new IllegalArgumentException("bad frame");
        return new Message(java.util.Arrays.copyOfRange(plain, 9, 9 + head),
                java.util.Arrays.copyOfRange(plain, 9 + head, 9 + head + body));
    }

    /**
     * How a response body travels, by its Content-Type: JSON (or no type) as a value, text as a
     * string, anything else, and anything that is not UTF-8, as the bytes themselves.
     */
    public static BodyKind bodyKind(String contentType, byte[] body) {
        String type = contentType == null ? "" : contentType.toLowerCase(java.util.Locale.ROOT);
        boolean json = type.isEmpty() || type.contains("json");
        boolean text = json || type.startsWith("text/") || type.contains("xml") || type.contains("javascript")
                || type.contains("x-www-form-urlencoded");
        if (!text || !isUtf8(body)) return BodyKind.BYTES;
        return json ? BodyKind.JSON : BodyKind.TEXT;
    }

    private static boolean isUtf8(byte[] bytes) {
        try {
            StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));
            return true;
        } catch (java.nio.charset.CharacterCodingException e) {
            return false;
        }
    }

    /** Responses shorter than this are not worth compressing. */
    public static final int COMPRESS_MIN = 1024;

    /**
     * Spec §5.1: a compressed response plaintext is {@code 0x00 ‖ length(4, BE) ‖ raw DEFLATE}. A JSON
     * text never starts with 0x00, so the receiver can tell. Returns {@code json} unchanged when it is
     * short or does not shrink.
     */
    public static byte[] deflate(byte[] json) {
        if (json.length < COMPRESS_MIN) return json;
        java.util.zip.Deflater deflater = new java.util.zip.Deflater(java.util.zip.Deflater.DEFAULT_COMPRESSION, true);
        try {
            deflater.setInput(json);
            deflater.finish();
            byte[] out = new byte[json.length];
            int n = deflater.deflate(out, 5, out.length - 5);
            if (!deflater.finished()) return json;
            ByteBuffer.wrap(out).put((byte) 0).putInt(n);
            return java.util.Arrays.copyOf(out, 5 + n);
        } finally {
            deflater.end();
        }
    }

    /** The JSON text of a response plaintext, inflating it when it is compressed. */
    public static byte[] inflate(byte[] plain) throws java.util.zip.DataFormatException {
        if (plain.length < 5 || plain[0] != 0) return plain;
        int length = ByteBuffer.wrap(plain, 1, 4).getInt();
        java.util.zip.Inflater inflater = new java.util.zip.Inflater(true);
        try {
            inflater.setInput(plain, 5, length);
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            while (!inflater.finished()) {
                int n = inflater.inflate(chunk);
                if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) break;
                out.write(chunk, 0, n);
            }
            return out.toByteArray();
        } finally {
            inflater.end();
        }
    }

    private static Cipher cipher(int mode, byte[] key, long counter, byte[] aad) throws GeneralSecurityException {
        byte[] nonce = ByteBuffer.allocate(12).putInt(0).putLong(counter).array();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG * 8, nonce));
        c.updateAAD(aad);
        return c;
    }
}
