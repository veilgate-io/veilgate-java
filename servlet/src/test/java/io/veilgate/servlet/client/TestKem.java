package io.veilgate.servlet.client;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.bouncycastle.math.ec.rfc7748.X25519;

import io.veilgate.crypto.Suite;

/**
 * Client half (key generation and decapsulation) of the two hybrid KEMs, the mirror image of
 * {@code io.veilgate.crypto.HybridKem}. Test-only: the real client is {@code @veilgate-io/client}.
 */
public final class TestKem {
    private static final byte[] XWING_LABEL = "\\.//^\\".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] P384_LABEL = "MLKEM1024-P384".getBytes(StandardCharsets.US_ASCII);
    private static final X9ECParameters P384 = CustomNamedCurves.getByName("secp384r1");
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Suite suite;
    private final MLKEMPrivateKeyParameters mlkemPrivate;
    private final byte[] curvePrivate;      // X25519 scalar, or the P-384 scalar as an unsigned big-endian integer
    private final byte[] curvePublic;
    private final byte[] publicKey;

    public TestKem(Suite suite) {
        this.suite = suite;
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(RANDOM,
                suite == Suite.HYBRID_768 ? MLKEMParameters.ml_kem_768 : MLKEMParameters.ml_kem_1024));
        AsymmetricCipherKeyPair pair = generator.generateKeyPair();
        this.mlkemPrivate = (MLKEMPrivateKeyParameters) pair.getPrivate();
        byte[] mlkemPublic = ((MLKEMPublicKeyParameters) pair.getPublic()).getEncoded();
        if (suite == Suite.HYBRID_768) {
            curvePrivate = new byte[X25519.SCALAR_SIZE];
            X25519.generatePrivateKey(RANDOM, curvePrivate);
            curvePublic = new byte[X25519.POINT_SIZE];
            X25519.generatePublicKey(curvePrivate, 0, curvePublic, 0);
        } else {
            BigInteger n = P384.getN();
            BigInteger d;
            do { d = new BigInteger(n.bitLength(), RANDOM); } while (d.signum() == 0 || d.compareTo(n) >= 0);
            curvePrivate = d.toByteArray();
            curvePublic = new FixedPointCombMultiplier().multiply(P384.getG(), d).normalize().getEncoded(false);
        }
        this.publicKey = concat(mlkemPublic, curvePublic);
        if (publicKey.length != suite.publicKeyLength()) throw new IllegalStateException("public key length " + publicKey.length);
    }

    public Suite suite() { return suite; }

    public byte[] publicKey() { return publicKey.clone(); }

    /** @return the 32-byte shared secret for the server's cipher text */
    public byte[] decapsulate(byte[] cipherText) {
        if (cipherText.length != suite.cipherTextLength()) throw new IllegalArgumentException("cipher text length " + cipherText.length);
        int split = cipherText.length - curvePublic.length;
        byte[] ctM = Arrays.copyOfRange(cipherText, 0, split);
        byte[] ctC = Arrays.copyOfRange(cipherText, split, cipherText.length);
        byte[] ssM = new MLKEMExtractor(mlkemPrivate).extractSecret(ctM);
        if (suite == Suite.HYBRID_768) {
            byte[] ssX = new byte[X25519.POINT_SIZE];
            if (!X25519.calculateAgreement(curvePrivate, 0, ctC, 0, ssX, 0)) throw new IllegalArgumentException("bad X25519 share");
            return sha3(ssM, ssX, ctC, curvePublic, XWING_LABEL);
        }
        ECPoint shared = P384.getCurve().decodePoint(ctC).multiply(new BigInteger(1, curvePrivate)).normalize();
        byte[] ssP = Arrays.copyOfRange(shared.getEncoded(false), 1, 49);   // x coordinate
        return sha3(ssM, ssP, ctC, curvePublic, P384_LABEL);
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

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
