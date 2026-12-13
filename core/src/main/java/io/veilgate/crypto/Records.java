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

    private static Cipher cipher(int mode, byte[] key, long counter, byte[] aad) throws GeneralSecurityException {
        byte[] nonce = ByteBuffer.allocate(12).putInt(0).putLong(counter).array();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG * 8, nonce));
        c.updateAAD(aad);
        return c;
    }
}
