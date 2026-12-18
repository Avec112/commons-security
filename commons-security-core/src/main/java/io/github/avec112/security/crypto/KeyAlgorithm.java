package io.github.avec112.security.crypto;

/**
 * Asymmetric key algorithms supported by {@link KeyStorageUtil}.
 */
public enum KeyAlgorithm {
    RSA("RSA"),
    /** Elliptic curve keys for ECDSA and ECIES (secp256r1, secp384r1 and secp521r1). */
    EC("EC"),
    ED25519("Ed25519");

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
