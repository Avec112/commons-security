package io.github.avec112.security.crypto;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.crypto.rsa.RsaKeySize;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import io.github.avec112.security.internal.RandomSource;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;
import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;

/**
 * A unified utility class for generating cryptographic key pairs.
 * The keys are generated with BouncyCastle, whatever the default security provider is.
 *
 * <p>A method with an algorithm, a size or a curve in the name gives keys of the same type in every version. The methods
 * with a general name follow the current recommendation, which can change in a later version. Their keys always work with
 * the general methods for the same purpose.</p>
 *
 * <p>Supports key generation for:</p>
 * <ul>
 *   <li><b>RSA</b> - 2048, 3072 (default), and 4096 bit keys</li>
 *   <li><b>Ed25519</b> - EdDSA signature curve (about 128-bit security). No longer recommended for new keys</li>
 *   <li><b>ECC (Elliptic Curve)</b> - secp256r1, secp384r1, secp521r1 for ECDSA and ECIES</li>
 *   <li><b>Post-quantum</b> - X-Wing for encryption, and ML-DSA-65 with Ed25519 for signatures. Recommended for new
 *       keys. ML-DSA-87 for signatures when others require it</li>
 * </ul>
 *
 * <p><b>Example usage:</b></p>
 * <pre>{@code
 * // Post-quantum keys, one key pair for encryption and one for signatures
 * KeyPair encryptionKeys = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
 * KeyPair signingKeys = KeyGeneratorUtil.generatePostQuantumSigningKeyPair();
 *
 * // EC keys for ECDSA or ECIES, or RSA keys, when the other side does not support post-quantum keys
 * KeyPair ecKeys = KeyGeneratorUtil.generateEcKeyPair();
 * KeyPair rsaKeys = KeyGeneratorUtil.generateRsaKeyPair();
 * }</pre>
 */
public class KeyGeneratorUtil extends BouncyCastleProviderInitializer {

    private static final RsaKeySize DEFAULT_RSA_KEY_SIZE = RsaKeySize.BIT_3072;
    private static final EccCurve DEFAULT_EC_CURVE = EccCurve.SECP384R1;

    private static final int HMAC_KEY_BYTES = 32;

    private KeyGeneratorUtil() {}

    // ========== AES Key Generation ==========

    /**
     * Generates a symmetric AES key with specified key size.
     *
     * @param keySize the AES key size as {@link AesKeySize} enum (BIT_128, BIT_192, or BIT_256)
     * @return generated SecretKey for AES encryption
     */
    public static SecretKey generateAesKey(AesKeySize keySize) {
        try {
            KeyGenerator keyGen = KeyGenerator.getInstance("AES", PROVIDER);
            keyGen.init(keySize.getKeySize(), RandomSource.get());
            return keyGen.generateKey();
        } catch (NoSuchAlgorithmException e) {
            throw unavailable(e);
        }
    }

    /**
     * Generates a 256-bit AES key (default and recommended).
     *
     * @return generated 256-bit SecretKey for AES encryption
     */
    public static SecretKey generateAesKey() {
        return generateAesKey(AesKeySize.BIT_256);
    }

    /**
     * Generates a 256-bit key for HMAC-SHA256.
     *
     * @return generated SecretKey for HMAC
     */
    public static SecretKey generateHmacKey() {
        return new SecretKeySpec(RandomUtil.randomBytes(HMAC_KEY_BYTES), "HmacSHA256");
    }

    // ========== RSA Key Generation ==========

    /**
     * Generates an RSA key pair with the specified key size. The keys work for both signatures and encryption, but use
     * separate key pairs for the two.
     *
     * @param keySize the key size for the RSA key pair, represented as a {@link RsaKeySize} enum. It supports key sizes of
     *                2048, 3072, or 4096 bits.
     * @return a {@link KeyPair} containing the public and private RSA keys generated with the specified size.
     */
    public static KeyPair generateRsaKeyPair(RsaKeySize keySize) {
        return generateKeyPair("RSA", new RSAKeyGenParameterSpec(keySize.getKeySize(), RSAKeyGenParameterSpec.F4));
    }

    /**
     * Generates an RSA key pair using the default key size 3072 bits.
     *
     * <p>The default size can change in a later version. Use {@link #generateRsaKeyPair(RsaKeySize)} or a method with the
     * size in the name to always get the same size.</p>
     *
     * @return a {@link KeyPair} containing the public and private RSA keys generated using the default key size.
     */
    public static KeyPair generateRsaKeyPair() {
        return generateRsaKeyPair(DEFAULT_RSA_KEY_SIZE);
    }

    /**
     * Generates an RSA key pair with 4096 bits.
     *
     * @return the key pair, of the same type in every version
     */
    public static KeyPair generateRsaKeyPair4096() {
        return generateRsaKeyPair(RsaKeySize.BIT_4096);
    }

    /**
     * Generates an RSA key pair with 3072 bits.
     *
     * @return the key pair, of the same type in every version
     */
    public static KeyPair generateRsaKeyPair3072() {
        return generateRsaKeyPair(RsaKeySize.BIT_3072);
    }

    /**
     * Generates an RSA key pair with 2048 bits, which gives 112 bits of security. Prefer at least 3072 bits for new keys.
     *
     * @return the key pair, of the same type in every version
     */
    public static KeyPair generateRsaKeyPair2048() {
        return generateRsaKeyPair(RsaKeySize.BIT_2048);
    }

    // ========== ECC Key Generation Methods ==========

    /**
     * Generates an ECC (Elliptic Curve) key pair for the specified curve.
     * The keys work for both ECDSA signatures and ECIES encryption, but use separate key pairs for the two.
     *
     * @param curve the elliptic curve to use (secp256r1, secp384r1, or secp521r1)
     * @return a {@link KeyPair} containing the public and private ECC keys
     */
    public static KeyPair generateEcKeyPair(EccCurve curve) {
        return generateKeyPair("EC", new ECGenParameterSpec(curve.getCurveName()));
    }

    /**
     * Generates an ECC key pair using the default curve (secp384r1).
     * Provides about 192-bit security, equivalent to RSA-7680.
     *
     * <p>The default curve can change in a later version. Use {@link #generateEcKeyPair(EccCurve)} or a method with the
     * curve in the name to always get the same curve.</p>
     *
     * @return a {@link KeyPair} containing the public and private ECC keys
     */
    public static KeyPair generateEcKeyPair() {
        return generateEcKeyPair(DEFAULT_EC_CURVE);
    }

    /**
     * Generates an Ed25519 key pair for EdDSA signatures.
     *
     * <p>Ed25519 is no longer recommended for new keys, unless others require it. Prefer
     * {@link #generatePostQuantumSigningKeyPair()}. Ed25519 provides:</p>
     * <ul>
     *   <li>High performance (faster than ECDSA and RSA)</li>
     *   <li>Security (128-bit, equivalent to RSA-3072)</li>
     *   <li>Deterministic signatures (same input always produces same signature)</li>
     *   <li>Small keys (32 bytes for public key, 32 bytes for private key)</li>
     * </ul>
     *
     * @return a {@link KeyPair} containing the Ed25519 public and private keys, of the same type in every version
     * @deprecated NIST has deprecated Ed25519, and disallows it for new signatures after 2027. Use
     *     {@link #generatePostQuantumSigningKeyPair()}, or {@link #generateSecp384r1KeyPair()} if the other side does not
     *     support it. This method is not planned to be removed, and existing keys keep working.
     */
    @Deprecated(since = "0.13.0", forRemoval = false)
    public static KeyPair generateEd25519KeyPair() {
        return generateKeyPair("Ed25519", NamedParameterSpec.ED25519);
    }

    // ========== Post-Quantum Key Generation ==========

    /**
     * Generates a key pair for {@link io.github.avec112.security.crypto.pq.PostQuantumCipher}. The keys are X-Wing keys,
     * which combine ML-KEM-768 and X25519. They cannot be used for signatures.
     *
     * <p>A later version can choose another algorithm here. Use {@link #generateXWingKeyPair()} to get the same type of keys
     * in every version.</p>
     *
     * @return the key pair
     */
    public static KeyPair generatePostQuantumEncryptionKeyPair() {
        return generateXWingKeyPair();
    }

    /**
     * Generates an X-Wing key pair ({@link KeyAlgorithm#X_WING}), which combines ML-KEM-768 and X25519, for
     * {@link io.github.avec112.security.crypto.pq.PostQuantumCipher}. The keys cannot be used for signatures.
     *
     * @return the key pair, of the same type in every version
     */
    public static KeyPair generateXWingKeyPair() {
        return generateKeyPair(KeyAlgorithm.X_WING);
    }

    /**
     * Generates a key pair for post-quantum signatures. The keys combine ML-DSA-65 and Ed25519 (RFC 10073). They cannot
     * be used for encryption.
     *
     * <p>A later version can choose another algorithm here. Use {@link #generateMlDsa65Ed25519KeyPair()} to get the same type
     * of keys in every version.</p>
     *
     * @return the key pair
     */
    public static KeyPair generatePostQuantumSigningKeyPair() {
        return generateMlDsa65Ed25519KeyPair();
    }

    /**
     * Generates a key pair that combines ML-DSA-65 and Ed25519 (RFC 10073, {@link KeyAlgorithm#ML_DSA_65_ED25519}) for
     * post-quantum signatures. The keys cannot be used for encryption.
     *
     * @return the key pair, of the same type in every version
     */
    public static KeyPair generateMlDsa65Ed25519KeyPair() {
        return generateKeyPair(KeyAlgorithm.ML_DSA_65_ED25519);
    }

    /**
     * Generates an ML-DSA-87 key pair (FIPS 204, {@link KeyAlgorithm#ML_DSA_87}) for post-quantum signatures. The keys
     * cannot be used for encryption.
     *
     * <p>Use it when others require ML-DSA-87. Otherwise, prefer {@link #generatePostQuantumSigningKeyPair()}, where
     * Ed25519 still protects the signatures if an error is found in ML-DSA.</p>
     *
     * <p>The private key only holds the seed, which the rest of the key is computed from. It is 54 bytes when encoded, and
     * is the form that RFC 9881 recommends.</p>
     *
     * @return the key pair, of the same type in every version
     */
    public static KeyPair generateMlDsa87KeyPair() {
        KeyPair keys = generateKeyPair(KeyAlgorithm.ML_DSA_87.getAlgorithmName(), MLDSAParameterSpec.ml_dsa_87);
        // BouncyCastle otherwise encodes both the seed and the expanded key
        return new KeyPair(keys.getPublic(), ((MLDSAPrivateKey) keys.getPrivate()).getPrivateKey(true));
    }

    private static KeyPair generateKeyPair(KeyAlgorithm algorithm) {
        return generateKeyPair(algorithm.getAlgorithmName(), null); // the name decides the parameters
    }

    /** The algorithms and parameters are fixed, and the provider is the one of the library, so they cannot fail. */
    private static KeyPair generateKeyPair(String algorithm, AlgorithmParameterSpec parameters) {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(algorithm, PROVIDER);
            // Without a source, BouncyCastle uses one that any code in the JVM can replace
            keyPairGenerator.initialize(parameters, RandomSource.get());
            return keyPairGenerator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw unavailable(e);
        }
    }

    private static IllegalStateException unavailable(GeneralSecurityException e) {
        return new IllegalStateException("The key cannot be generated", e);
    }

    /**
     * Generates a secp256r1 (P-256) key pair.
     * Equivalent to 3072-bit RSA security. No longer recommended for new keys, unless others require it.
     *
     * @return a {@link KeyPair} for secp256r1 curve, of the same type in every version
     * @deprecated NIST has deprecated P-256, and disallows it for new signatures and encryption after 2027. Use
     *     {@link #generatePostQuantumSigningKeyPair()} or {@link #generatePostQuantumEncryptionKeyPair()}, or
     *     {@link #generateSecp384r1KeyPair()} if the other side does not support them. This method is not planned to be
     *     removed, and existing keys keep working.
     */
    @Deprecated(since = "0.13.0", forRemoval = false)
    public static KeyPair generateSecp256r1KeyPair() {
        return generateEcKeyPair(EccCurve.SECP256R1);
    }

    /**
     * Generates a secp384r1 (P-384) key pair.
     * Equivalent to 7680-bit RSA security.
     *
     * @return a {@link KeyPair} for secp384r1 curve, of the same type in every version
     */
    public static KeyPair generateSecp384r1KeyPair() {
        return generateEcKeyPair(EccCurve.SECP384R1);
    }

    /**
     * Generates a secp521r1 (P-521) key pair.
     * Equivalent to 15360-bit RSA security.
     *
     * @return a {@link KeyPair} for secp521r1 curve, of the same type in every version
     */
    public static KeyPair generateSecp521r1KeyPair() {
        return generateEcKeyPair(EccCurve.SECP521R1);
    }
}
