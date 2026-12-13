package io.veilgate.crypto;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/** Cipher suites fixed by the Veilgate protocol spec §1. Both are hybrid (classical + ML-KEM). */
public enum Suite {
    /** ML-KEM-768 + X25519 (X-Wing, draft-connolly-cfrg-xwing-kem). NIST level 3. */
    HYBRID_768("hybrid-768", 3, 1216, 1120),
    /** ML-KEM-1024 + P-384 (draft-irtf-cfrg-concrete-hybrid-kems, MLKEM1024-P384). NIST level 5. */
    HYBRID_1024("hybrid-1024", 5, 1665, 1665);

    private final String id;
    private final int level;
    private final int publicKeyLength;
    private final int cipherTextLength;

    Suite(String id, int level, int publicKeyLength, int cipherTextLength) {
        this.id = id;
        this.level = level;
        this.publicKeyLength = publicKeyLength;
        this.cipherTextLength = cipherTextLength;
    }

    public String id() { return id; }
    public int level() { return level; }
    public int publicKeyLength() { return publicKeyLength; }
    public int cipherTextLength() { return cipherTextLength; }

    /** Key-schedule label: {@code "veilgate v1 " + id}. */
    public byte[] label() { return ("veilgate v1 " + id).getBytes(StandardCharsets.UTF_8); }

    public static Optional<Suite> byId(String id) {
        return Arrays.stream(values()).filter(s -> s.id.equals(id)).findFirst();
    }

    /** Suites meeting a minimum NIST level, weakest first. */
    public static List<Suite> atLeast(int minLevel) {
        return Arrays.stream(values()).filter(s -> s.level >= minLevel).toList();
    }
}
