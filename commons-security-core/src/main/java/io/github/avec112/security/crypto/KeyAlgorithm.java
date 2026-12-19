package io.github.avec112.security.crypto;

/**
 * Asymmetric key algorithms supported by the library.
 */
public enum KeyAlgorithm {
    RSA("RSA"),
    /** Elliptic curve keys for ECDSA and ECIES (secp256r1, secp384r1 and secp521r1). */
    EC("EC"),
    ED25519("Ed25519"),
    /** Post-quantum encryption keys, which combine ML-KEM-768 and X25519. */
    X_WING("X-WING"),
    /** Post-quantum signature keys, which combine ML-DSA-65 and Ed25519 (RFC 10073). */
    ML_DSA_65_ED25519("MLDSA65-Ed25519-SHA512");

    private final String algorithmName;

    KeyAlgorithm(String algorithmName) {
        this.algorithmName = algorithmName;
    }

    /**
     * Returns the algorithm name used by the Java Security API.
     *
     * @return the algorithm name (e.g., "RSA", "Ed25519")
     */
    public String getAlgorithmName() {
        return algorithmName;
    }
}
