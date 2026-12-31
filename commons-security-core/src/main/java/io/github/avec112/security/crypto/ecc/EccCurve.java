package io.github.avec112.security.crypto.ecc;

/**
 * The curves for EC keys, which are used for ECDSA signatures and ECIES encryption. Ed25519 keys are not EC keys, and
 * are generated with {@code KeyGeneratorUtil.generateEd25519KeyPair()}.
 *
 * <ul>
 *   <li><b>secp256r1 (P-256)</b> - NIST curve for ECDSA signatures and ECIES encryption</li>
 *   <li><b>secp384r1 (P-384)</b> - NIST curve for new EC keys, and the default</li>
 *   <li><b>secp521r1 (P-521)</b> - NIST curve for maximum security</li>
 * </ul>
 *
 * <p><b>Recommended curves:</b></p>
 * <ul>
 *   <li>secp384r1 for new EC keys. This is the default</li>
 *   <li>secp521r1 when others require it</li>
 *   <li>secp256r1 only for existing keys, or when others require it. NIST no longer recommends it for new keys</li>
 * </ul>
 *
 * <p>Prefer post-quantum keys to EC keys when the other side supports them, see
 * {@code KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair()} and
 * {@code KeyGeneratorUtil.generatePostQuantumSigningKeyPair()}.</p>
 */
public enum EccCurve {

    /**
     * secp256r1 (also known as P-256 or prime256v1) - NIST standardized curve.
     * Provides approximately 128-bit security, equivalent to RSA-3072.
     * Widely supported for ECDSA signatures and ECIES encryption, but no longer recommended for new keys.
     *
     * @deprecated NIST has deprecated P-256, and disallows it for new signatures and encryption after 2027. Use post-quantum
     *     keys, or {@link #SECP384R1} if the other side does not support them. The curve is not planned to be removed, and
     *     existing keys keep working.
     */
    @Deprecated(since = "0.13.0", forRemoval = false)
    SECP256R1("secp256r1", 256),

    /**
     * secp384r1 (also known as P-384) - NIST standardized curve.
     * Provides approximately 192-bit security, equivalent to RSA-7680.
     * The default for new EC keys.
     */
    SECP384R1("secp384r1", 384),

    /**
     * secp521r1 (also known as P-521) - NIST standardized curve.
     * Provides approximately 256-bit security, equivalent to RSA-15360.
     * Maximum security level for standards-based ECC.
     */
    SECP521R1("secp521r1", 521);

    private final String curveName;
    private final int keySize;

    EccCurve(String curveName, int keySize) {
        this.curveName = curveName;
        this.keySize = keySize;
    }

    /**
     * Returns the standard curve name used by Java Security API.
     *
     * @return the curve name (e.g., "secp256r1")
     */
    public String getCurveName() {
        return curveName;
    }

    /**
     * Returns the nominal key size in bits.
     *
     * @return the key size in bits
     */
    public int getKeySize() {
        return keySize;
    }
}
