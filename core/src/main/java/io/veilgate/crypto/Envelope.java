package io.veilgate.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Spec §4: both handshake messages are sealed with keys derived from the token alone, so the
 * handshake shows no field name, suite id or key, and only a holder of the token can answer it.
 *
 * <pre>
 * okm      = HKDF-SHA256(ikm = SHA-256(token), salt = "veilgate v2 open", info = "keys", 64)
 * envelope = nonce(12, random) ‖ AES-256-GCM(key, nonce, aad, plaintext)
 * request  : key okm[0..32),  aad "open"
 * response : key okm[32..64), aad "opened" ‖ nonce of the request
 * </pre>
 */
public final class Envelope {
    public static final int NONCE = 12;
    public static final int MIN_LENGTH = NONCE + Records.TAG;
    private static final byte[] SALT = "veilgate v2 open".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] INFO = "keys".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OPEN = "open".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OPENED = "opened".getBytes(StandardCharsets.US_ASCII);
    private static final SecureRandom RANDOM = new SecureRandom();

    private Envelope() {}

    /** The two envelope keys of one token. */
    public record Keys(byte[] c2s, byte[] s2c) {}

    public static Keys keys(String token) {
        try {
            byte[] ikm = MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8));
            byte[] okm = KeySchedule.hkdf(ikm, SALT, INFO, 64);
            return new Keys(Arrays.copyOfRange(okm, 0, 32), Arrays.copyOfRange(okm, 32, 64));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** AAD of a handshake request. */
    public static byte[] requestAad() { return OPEN.clone(); }

    /** AAD of a handshake response: bound to the nonce of the request it answers. */
    public static byte[] responseAad(byte[] requestEnvelope) {
        return HybridKem.concat(OPENED, Arrays.copyOfRange(requestEnvelope, 0, NONCE));
    }

    public static byte[] seal(byte[] key, byte[] aad, byte[] plain) {
        byte[] nonce = new byte[NONCE];
        RANDOM.nextBytes(nonce);
        try {
            return HybridKem.concat(nonce, cipher(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plain));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** @throws GeneralSecurityException if the envelope was not sealed with this key (another token, or altered). */
    public static byte[] open(byte[] key, byte[] aad, byte[] envelope) throws GeneralSecurityException {
        if (envelope.length < MIN_LENGTH) throw new GeneralSecurityException("envelope too short");
        return cipher(Cipher.DECRYPT_MODE, key, Arrays.copyOfRange(envelope, 0, NONCE), aad)
                .doFinal(envelope, NONCE, envelope.length - NONCE);
    }

    private static Cipher cipher(int mode, byte[] key, byte[] nonce, byte[] aad) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(Records.TAG * 8, nonce));
        c.updateAAD(aad);
        return c;
    }
}
