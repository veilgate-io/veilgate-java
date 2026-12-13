package io.veilgate.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Spec §2: {@code okm = HKDF-SHA256(ikm = sharedSecret, salt = SHA-256(token), info = LABEL ‖ SHA-256(pk ‖ ct), 96)}.
 * The token is never transmitted; it only salts the schedule.
 */
public final class KeySchedule {
    private KeySchedule() {}

    /** The three 32-byte secrets derived for a session. */
    public record Keys(byte[] c2s, byte[] s2c, byte[] chan) {}

    public static Keys derive(Suite suite, byte[] sharedSecret, String token, byte[] pk, byte[] ct) {
        try {
            byte[] salt = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            MessageDigest t = MessageDigest.getInstance("SHA-256");
            t.update(pk);
            t.update(ct);
            byte[] info = HybridKem.concat(suite.label(), t.digest());
            byte[] okm = hkdf(sharedSecret, salt, info, 96);
            return new Keys(Arrays.copyOfRange(okm, 0, 32), Arrays.copyOfRange(okm, 32, 64), Arrays.copyOfRange(okm, 64, 96));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** RFC 5869 HKDF with HMAC-SHA256. */
    public static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info, int length) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] out = new byte[length];
        byte[] block = new byte[0];
        for (int pos = 0, i = 1; pos < length; i++) {
            mac.update(block);
            mac.update(info);
            mac.update((byte) i);
            block = mac.doFinal();
            int n = Math.min(block.length, length - pos);
            System.arraycopy(block, 0, out, pos, n);
            pos += n;
        }
        return out;
    }
}
