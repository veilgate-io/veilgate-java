package io.veilgate.crypto;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.bouncycastle.math.ec.rfc7748.X25519;

/**
 * Server half (encapsulation) of the two hybrid KEMs, byte-compatible with the noble presets
 * {@code ml_kem768_x25519} and {@code ml_kem1024_p384} used by the JS client.
 *
 * <pre>
 * pk = pk_mlkem ‖ pk_curve        ct = ct_mlkem ‖ ct_curve
 * ss = SHA3-256(ss_mlkem ‖ ss_curve ‖ ct_curve ‖ pk_curve ‖ label)
 * </pre>
 * hybrid-768: curve = X25519 (32 B), label = {@code \.//^\} (X-Wing).<br>
 * hybrid-1024: curve = P-384 uncompressed points (97 B), ss_curve = x coordinate (48 B), label = {@code MLKEM1024-P384}.
 */
public final class HybridKem {
    private static final byte[] XWING_LABEL = "\\.//^\\".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] P384_LABEL = "MLKEM1024-P384".getBytes(StandardCharsets.US_ASCII);
    private static final X9ECParameters P384 = CustomNamedCurves.getByName("secp384r1");
    private static final int MLKEM768_PK = 1184, MLKEM1024_PK = 1568, P384_POINT = 97;

    private final SecureRandom random;

    public HybridKem(SecureRandom random) { this.random = random; }

    /** Result of encapsulating to a client public key. */
    public record Encapsulation(byte[] cipherText, byte[] sharedSecret) {}

    /** @throws IllegalArgumentException if the public key is malformed for the suite. */
    public Encapsulation encapsulate(Suite suite, byte[] publicKey) {
        if (publicKey.length != suite.publicKeyLength()) throw new IllegalArgumentException("bad public key length");
        try {
            return switch (suite) {
                case HYBRID_768 -> xwing(publicKey);
                case HYBRID_1024 -> mlkem1024p384(publicKey);
            };
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new IllegalArgumentException("bad public key", e);
        }
    }

    private Encapsulation xwing(byte[] pk) {
        byte[] pkM = Arrays.copyOfRange(pk, 0, MLKEM768_PK);
        byte[] pkX = Arrays.copyOfRange(pk, MLKEM768_PK, pk.length);
        SecretWithEncapsulation m = new MLKEMGenerator(random)
                .generateEncapsulated(new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, pkM));
        byte[] eph = new byte[X25519.SCALAR_SIZE];
        X25519.generatePrivateKey(random, eph);
        byte[] ctX = new byte[X25519.POINT_SIZE];
        X25519.generatePublicKey(eph, 0, ctX, 0);
        byte[] ssX = new byte[X25519.POINT_SIZE];
        if (!X25519.calculateAgreement(eph, 0, pkX, 0, ssX, 0)) throw new IllegalArgumentException("bad X25519 public key");
        Arrays.fill(eph, (byte) 0);
        byte[] ss = sha3(m.getSecret(), ssX, ctX, pkX, XWING_LABEL);
        return new Encapsulation(concat(m.getEncapsulation(), ctX), ss);
    }

    private Encapsulation mlkem1024p384(byte[] pk) {
        byte[] pkM = Arrays.copyOfRange(pk, 0, MLKEM1024_PK);
        byte[] pkP = Arrays.copyOfRange(pk, MLKEM1024_PK, pk.length);
        if (pkP.length != P384_POINT || pkP[0] != 0x04) throw new IllegalArgumentException("bad P-384 public key");
        SecretWithEncapsulation m = new MLKEMGenerator(random)
                .generateEncapsulated(new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_1024, pkM));
        ECPoint peer = P384.getCurve().decodePoint(pkP);          // validates the point is on the curve
        if (peer.isInfinity() || !peer.isValid()) throw new IllegalArgumentException("bad P-384 public key");
        BigInteger n = P384.getN();
        BigInteger d;
        do { d = new BigInteger(n.bitLength(), random); } while (d.signum() == 0 || d.compareTo(n) >= 0);
        byte[] ctP = new FixedPointCombMultiplier().multiply(P384.getG(), d).normalize().getEncoded(false);
        ECPoint shared = peer.multiply(d).normalize();
        if (shared.isInfinity()) throw new IllegalArgumentException("bad P-384 public key");
        byte[] full = shared.getEncoded(false);                    // 0x04 ‖ x ‖ y
        byte[] ssP = Arrays.copyOfRange(full, 1, 49);              // x only (SEC 1 ECDH primitive output, 48 B)
        byte[] ss = sha3(m.getSecret(), ssP, ctP, pkP, P384_LABEL);
        return new Encapsulation(concat(m.getEncapsulation(), ctP), ss);
    }

    private static byte[] sha3(byte[]... parts) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA3-256");
            for (byte[] p : parts) d.update(p);
            return d.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
