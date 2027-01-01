package io.github.avec112.security.crypto.sign;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import io.github.avec112.security.internal.MlDsa87;
import io.github.avec112.security.internal.RandomSource;
import io.github.avec112.security.internal.Utf8;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.ECKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSASSAPSSparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/**
 * Unified utility class for creating and verifying digital signatures.
 *
 * <p>A key of the wrong type gives {@link InvalidKeyException}. No argument can be null.</p>
 *
 * <p>A key that is too weak also gives {@link InvalidKeyException} when signing, but not when verifying, so that existing
 * signatures can be verified. Check the strength of keys from others before trusting them.</p>
 *
 * <p>A key that is not supported, such as an EC key on another curve than secp256r1, secp384r1 or secp521r1, gives
 * {@link InvalidKeyException} both when signing and verifying. It is never reported as an invalid signature.</p>
 *
 * <p>The general methods, {@code sign}, {@code verify} and {@code requireValid}, accept every type of signing key that
 * the library supports, and a later version can accept more. Each type of key keeps its algorithm. The methods with an
 * algorithm in the name only accept keys for that algorithm, in every version.</p>
 *
 * <p>The {@code PostQuantum} methods accept every type of post-quantum signing key that the library supports. Today, that
 * is {@link KeyAlgorithm#ML_DSA_65_ED25519} and {@link KeyAlgorithm#ML_DSA_87}, but a later version can accept more. To
 * only accept one, load the key with a {@code KeyAlgorithm}, or check it with {@code KeyStorageUtil.getKeyMetadata()}.</p>
 *
 * <p>The {@code requireValid} methods throw {@link SignatureException} for a signature that is not valid. The
 * {@code verify} methods return false instead, so remember to check the result. An error in the provider, for example from
 * hardware, cannot be told apart from a malformed signature, and gives the same answer. The exception from
 * {@code requireValid} then has the one from the provider as its cause.</p>
 *
 * <p>Supports multiple signature algorithms:</p>
 * <ul>
 *   <li><b>RSASSA-PSS</b> - Modern RSA signature scheme with probabilistic padding</li>
 *   <li><b>Ed25519</b> - ECC signature (fastest, deterministic, 64-byte signatures). No longer recommended for new
 *       keys</li>
 *   <li><b>ECDSA</b> - Standards-compliant ECC signature (probabilistic)</li>
 *   <li><b>ML-DSA-65 with Ed25519</b> - Post-quantum signature (RFC 10073, probabilistic, 3373-byte signatures).
 *       Recommended for new keys</li>
 *   <li><b>ML-DSA-87</b> - Post-quantum signature (FIPS 204, probabilistic, 4627-byte signatures), for when others
 *       require it</li>
 * </ul>
 *
 * <p><b>Example usage:</b></p>
 * <pre>{@code
 * // The key decides the algorithm
 * KeyPair keys = KeyGeneratorUtil.generatePostQuantumSigningKeyPair(); // recommended for new keys
 * byte[] signature = SignatureUtil.sign("data", keys.getPrivate());
 * SignatureUtil.requireValid(signature, "data", keys.getPublic()); // throws SignatureException if it is not valid
 *
 * // Or only accept keys for one algorithm
 * byte[] rsaSignature = SignatureUtil.signRsa("data", rsaKeys.getPrivate());
 * }</pre>
 */
public class SignatureUtil extends BouncyCastleProviderInitializer {

    private static final String NOT_VALID = "The signature is not valid";
    private static final String RSA_ALGORITHM = "RSASSA-PSS";
    private static final String ED25519_ALGORITHM = "Ed25519";

    // Recommended parameters for SHA-256 PSS
    private static final PSSParameterSpec PSS_SHA256_PARAMS = new PSSParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            32, // salt length in bytes
            1 // trailer field (always 1)
            );

    private static final Map<EccCurve, ECParameterSpec> CURVES = curves();

    private SignatureUtil() {}

    // ========== Algorithm chosen from the key ==========

    /**
     * Signs the given text with the algorithm of the key: RSASSA-PSS for RSA, ECDSA for EC, Ed25519 for Ed25519,
     * and ML-DSA-65 with Ed25519 or ML-DSA-87 for post-quantum keys.
     *
     * @param data       the string to sign
     * @param privateKey the private key
     * @return the signature bytes
     * @throws GeneralSecurityException if signing fails, for example because the key cannot be used for signatures
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static byte[] sign(String data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        return sign(Utf8.encode(data), privateKey);
    }

    /**
     * Signs the given byte array with the algorithm of the key: RSASSA-PSS for RSA, ECDSA for EC, Ed25519 for
     * Ed25519, and ML-DSA-65 with Ed25519 or ML-DSA-87 for post-quantum keys.
     *
     * @param data       the data to sign
     * @param privateKey the private key
     * @return the signature bytes
     * @throws GeneralSecurityException if signing fails, for example because the key cannot be used for signatures
     */
    public static byte[] sign(byte[] data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        return switch (algorithmOf(privateKey)) {
            case RSA -> signRsa(data, privateKey);
            case EC -> signEcdsa(data, privateKey);
            case ED25519 -> signEd25519(data, privateKey);
            case ML_DSA_65_ED25519, ML_DSA_87 -> signPostQuantum(data, privateKey);
            case X_WING -> throw notForSignatures(privateKey);
        };
    }

    /**
     * Verifies a signature for the given text with the algorithm of the key. Only the key decides the algorithm, never
     * the signature.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the public key
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails, for example because the key cannot be used for signatures
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static boolean verify(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        return verify(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Verifies a signature for the given byte array with the algorithm of the key. Only the key decides the algorithm,
     * never the signature.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the public key
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails, for example because the key cannot be used for signatures
     */
    public static boolean verify(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        return check(algorithmOf(publicKey), signatureBytes, data, publicKey) == null;
    }

    /**
     * Requires that a signature is valid for the given text, with the algorithm of the key. Does the same as
     * {@link #verify(byte[], String, PublicKey)}, but the result cannot be ignored by mistake.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key cannot be used for signatures
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static void requireValid(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        requireValid(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Requires that a signature is valid for the given byte array, with the algorithm of the key. Does the same as
     * {@link #verify(byte[], byte[], PublicKey)}, but the result cannot be ignored by mistake.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key cannot be used for signatures
     */
    public static void requireValid(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        throwIfInvalid(check(algorithmOf(publicKey), signatureBytes, data, publicKey));
    }

    // ========== RSA Signatures (RSASSA-PSS) ==========

    /**
     * Signs the given text using RSASSA-PSS (SHA-256 + MGF1).
     *
     * @param data       the string to sign
     * @param privateKey the RSA private key
     * @return the signature bytes
     * @throws GeneralSecurityException if signing fails
     */
    public static byte[] signRsa(String data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        return signRsa(Utf8.encode(data), privateKey);
    }

    /**
     * Signs the given byte array using RSASSA-PSS (SHA-256 + MGF1).
     *
     * @param data       the data to sign
     * @param privateKey the RSA private key
     * @return the signature bytes
     * @throws GeneralSecurityException if signing fails
     */
    public static byte[] signRsa(byte[] data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        requireSha256Pss(privateKey);
        return signWith(Signature.getInstance(RSA_ALGORITHM), PSS_SHA256_PARAMS, data, privateKey);
    }

    /**
     * Verifies a signature for the given text using RSASSA-PSS (SHA-256 + MGF1).
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the RSA public key
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails
     */
    public static boolean verifyRsa(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(signatureBytes, "signatureBytes cannot be null");
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        return verifyRsa(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Verifies a signature for the given byte array using RSASSA-PSS (SHA-256 + MGF1).
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the RSA public key
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails
     */
    public static boolean verifyRsa(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        return check(KeyAlgorithm.RSA, signatureBytes, data, publicKey) == null;
    }

    /**
     * Requires that a signature is valid for the given text, using RSASSA-PSS (SHA-256 + MGF1). Does the same as
     * {@link #verifyRsa(byte[], String, PublicKey)}, but the result cannot be ignored by mistake.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the RSA public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key has another type
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static void requireValidRsa(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        requireValidRsa(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Requires that a signature is valid for the given byte array, using RSASSA-PSS (SHA-256 + MGF1). Does the same as
     * {@link #verifyRsa(byte[], byte[], PublicKey)}, but the result cannot be ignored by mistake.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the RSA public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key has another type
     */
    public static void requireValidRsa(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        throwIfInvalid(check(KeyAlgorithm.RSA, signatureBytes, data, publicKey));
    }

    // ========== Ed25519 Signatures (ECC-based) ==========

    /**
     * Signs the given text using Ed25519.
     * Ed25519 provides fast, deterministic signatures with 128-bit security (equivalent to RSA-3072).
     *
     * @param data       the string to sign
     * @param privateKey the Ed25519 private key
     * @return the signature bytes (64 bytes)
     * @throws GeneralSecurityException if signing fails
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static byte[] signEd25519(String data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        return signEd25519(Utf8.encode(data), privateKey);
    }

    /**
     * Signs the given byte array using Ed25519.
     *
     * @param data       the data to sign
     * @param privateKey the Ed25519 private key
     * @return the signature bytes (64 bytes)
     * @throws GeneralSecurityException if signing fails
     */
    public static byte[] signEd25519(byte[] data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        return signWith(Signature.getInstance(ED25519_ALGORITHM), null, data, privateKey);
    }

    /**
     * Verifies an Ed25519 signature for the given text.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the Ed25519 public key
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static boolean verifyEd25519(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(signatureBytes, "signatureBytes cannot be null");
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        return verifyEd25519(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Verifies an Ed25519 signature for the given byte array.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the Ed25519 public key
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails
     */
    public static boolean verifyEd25519(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        return check(KeyAlgorithm.ED25519, signatureBytes, data, publicKey) == null;
    }

    /**
     * Requires that a signature is valid for the given text, using Ed25519. Does the same as
     * {@link #verifyEd25519(byte[], String, PublicKey)}, but the result cannot be ignored by mistake.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the Ed25519 public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key has another type
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static void requireValidEd25519(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        requireValidEd25519(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Requires that a signature is valid for the given byte array, using Ed25519. Does the same as
     * {@link #verifyEd25519(byte[], byte[], PublicKey)}, but the result cannot be ignored by mistake.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the Ed25519 public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key has another type
     */
    public static void requireValidEd25519(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        throwIfInvalid(check(KeyAlgorithm.ED25519, signatureBytes, data, publicKey));
    }

    // ========== ECDSA Signatures (ECC-based) ==========

    /**
     * Signs the given text using ECDSA (Elliptic Curve Digital Signature Algorithm).
     * The hash follows the curve: SHA-256 for secp256r1, SHA-384 for secp384r1 and SHA-512 for secp521r1.
     *
     * @param data       the string to sign
     * @param privateKey the ECDSA private key (secp256r1, secp384r1, or secp521r1)
     * @return the signature bytes
     * @throws GeneralSecurityException if signing fails
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static byte[] signEcdsa(String data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        return signEcdsa(Utf8.encode(data), privateKey);
    }

    /**
     * Signs the given byte array using ECDSA with the appropriate hash algorithm for the key.
     *
     * @param data       the data to sign
     * @param privateKey the ECDSA private key (secp256r1, secp384r1, or secp521r1)
     * @return the signature bytes
     * @throws GeneralSecurityException if signing fails
     */
    public static byte[] signEcdsa(byte[] data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        return signWith(Signature.getInstance(determineEcdsaAlgorithm(privateKey)), null, data, privateKey);
    }

    /**
     * Signs the given text using ECDSA, with a private key that does not say which curve it is on, such as a key in an
     * HSM. See {@link #signEcdsa(byte[], PrivateKey, PublicKey)}.
     *
     * @param data       the string to sign
     * @param privateKey the ECDSA private key (secp256r1, secp384r1, or secp521r1)
     * @param publicKey  the public key that belongs to the private key
     * @return the signature bytes
     * @throws GeneralSecurityException if signing fails, for example because the keys are on different curves
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static byte[] signEcdsa(String data, PrivateKey privateKey, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        return signEcdsa(Utf8.encode(data), privateKey, publicKey);
    }

    /**
     * Signs the given byte array using ECDSA, with a private key that does not say which curve it is on, such as a key in
     * an HSM. The curve decides the hash, and is read from the public key. The signature is of the same kind as from
     * {@link #signEcdsa(byte[], PrivateKey)}, which is enough for other keys.
     *
     * <p>The public key is often in the certificate that is stored with the private key:
     * {@code keyStore.getCertificate(alias).getPublicKey()}. If the private key does not say its curve, a public key that
     * belongs to another private key cannot be detected, and the signature will not be valid for that public key.</p>
     *
     * @param data       the data to sign
     * @param privateKey the ECDSA private key (secp256r1, secp384r1, or secp521r1)
     * @param publicKey  the public key that belongs to the private key
     * @return the signature bytes
     * @throws GeneralSecurityException if signing fails, for example because the keys are on different curves
     */
    public static byte[] signEcdsa(byte[] data, PrivateKey privateKey, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        String algorithm = determineEcdsaAlgorithm(publicKey);
        ECParameterSpec parameters = ecParametersOf(privateKey);
        if (parameters != null && !isSameCurve(parameters, ecParametersOf(publicKey))) {
            throw new InvalidKeyException("The private and the public key are on different curves");
        }
        return signWith(Signature.getInstance(algorithm), null, data, privateKey);
    }

    /**
     * Verifies an ECDSA signature for the given text.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the ECDSA public key (secp256r1, secp384r1, or secp521r1)
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static boolean verifyEcdsa(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(signatureBytes, "signatureBytes cannot be null");
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        return verifyEcdsa(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Verifies an ECDSA signature for the given byte array.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the ECDSA public key (secp256r1, secp384r1, or secp521r1)
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails
     */
    public static boolean verifyEcdsa(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        return check(KeyAlgorithm.EC, signatureBytes, data, publicKey) == null;
    }

    /**
     * Requires that a signature is valid for the given text, using ECDSA. Does the same as
     * {@link #verifyEcdsa(byte[], String, PublicKey)}, but the result cannot be ignored by mistake.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the EC public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key has another type
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static void requireValidEcdsa(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        requireValidEcdsa(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Requires that a signature is valid for the given byte array, using ECDSA. Does the same as
     * {@link #verifyEcdsa(byte[], byte[], PublicKey)}, but the result cannot be ignored by mistake.
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the EC public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key has another type
     */
    public static void requireValidEcdsa(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        throwIfInvalid(check(KeyAlgorithm.EC, signatureBytes, data, publicKey));
    }

    // ========== Post-Quantum Signatures (ML-DSA-65 with Ed25519, and ML-DSA-87) ==========

    /**
     * Signs the given text with the algorithm of the post-quantum key: ML-DSA-65 combined with Ed25519 (RFC 10073), where
     * both have to be broken to forge a signature, or ML-DSA-87 (FIPS 204).
     *
     * <p>A later version can accept more types of post-quantum keys, see {@link SignatureUtil}.</p>
     *
     * @param data       the string to sign
     * @param privateKey the post-quantum signing key
     * @return the signature bytes (3373 bytes for ML-DSA-65 with Ed25519, and 4627 for ML-DSA-87)
     * @throws GeneralSecurityException if signing fails
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static byte[] signPostQuantum(String data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        return signPostQuantum(Utf8.encode(data), privateKey);
    }

    /**
     * Signs the given byte array with the algorithm of the post-quantum key: ML-DSA-65 combined with Ed25519 (RFC 10073)
     * or ML-DSA-87 (FIPS 204).
     *
     * <p>A later version can accept more types of post-quantum keys, see {@link SignatureUtil}.</p>
     *
     * @param data       the data to sign
     * @param privateKey the post-quantum signing key
     * @return the signature bytes (3373 bytes for ML-DSA-65 with Ed25519, and 4627 for ML-DSA-87)
     * @throws GeneralSecurityException if signing fails
     */
    public static byte[] signPostQuantum(byte[] data, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        return signWith(
                Signature.getInstance(postQuantumAlgorithmOf(privateKey).getAlgorithmName()), null, data, privateKey);
    }

    /**
     * Verifies a post-quantum signature for the given text. With ML-DSA-65 and Ed25519, both parts must be
     * valid.
     *
     * <p>A later version can accept more types of post-quantum keys, see {@link SignatureUtil}.</p>
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the post-quantum public key
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static boolean verifyPostQuantum(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        return verifyPostQuantum(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Verifies a post-quantum signature for the given byte array. With ML-DSA-65 and Ed25519, both parts must
     * be valid.
     *
     * <p>A later version can accept more types of post-quantum keys, see {@link SignatureUtil}.</p>
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the post-quantum public key
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if verification fails
     */
    public static boolean verifyPostQuantum(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        return check(postQuantumAlgorithmOf(publicKey), signatureBytes, data, publicKey) == null;
    }

    /**
     * Requires that a signature is valid for the given text, using a post-quantum key. Does the same as
     * {@link #verifyPostQuantum(byte[], String, PublicKey)}, but the result cannot be ignored by mistake.
     *
     * <p>A later version can accept more types of post-quantum keys, see {@link SignatureUtil}.</p>
     *
     * @param signatureBytes the signature to verify
     * @param data           the original string
     * @param publicKey      the post-quantum public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key has another type
     * @throws IllegalArgumentException if the text is not valid Unicode
     */
    public static void requireValidPostQuantum(byte[] signatureBytes, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");

        requireValidPostQuantum(signatureBytes, Utf8.encode(data), publicKey);
    }

    /**
     * Requires that a signature is valid for the given byte array, using a post-quantum key. Does the same as
     * {@link #verifyPostQuantum(byte[], byte[], PublicKey)}, but the result cannot be ignored by mistake.
     *
     * <p>A later version can accept more types of post-quantum keys, see {@link SignatureUtil}.</p>
     *
     * @param signatureBytes the signature to verify
     * @param data           the original data
     * @param publicKey      the post-quantum public key
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if verification fails, for example because the key has another type
     */
    public static void requireValidPostQuantum(byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        throwIfInvalid(check(postQuantumAlgorithmOf(publicKey), signatureBytes, data, publicKey));
    }

    // ========== Helper Methods ==========

    private static void throwIfInvalid(SignatureException invalid) throws SignatureException {
        if (invalid != null) {
            throw invalid;
        }
    }

    /** Returns the exception for a signature that is not valid, or null if it is valid. */
    private static SignatureException check(
            KeyAlgorithm algorithm, byte[] signatureBytes, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        Objects.requireNonNull(signatureBytes, "signatureBytes cannot be null");
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        if (algorithm == KeyAlgorithm.RSA) {
            requireSha256Pss(publicKey);
        }
        Signature signature =
                switch (algorithm) {
                    case RSA -> Signature.getInstance(RSA_ALGORITHM);
                    case EC -> Signature.getInstance(determineEcdsaAlgorithm(publicKey));
                    case ED25519 -> Signature.getInstance(ED25519_ALGORITHM);
                    case ML_DSA_65_ED25519, ML_DSA_87 -> Signature.getInstance(algorithm.getAlgorithmName());
                    case X_WING -> throw notForSignatures(publicKey);
                };
        signature.initVerify(publicKey);
        if (algorithm == KeyAlgorithm.RSA) {
            signature.setParameter(PSS_SHA256_PARAMS); // after the key, which decides the provider
        }
        signature.update(data);
        try {
            return signature.verify(signatureBytes) ? null : new SignatureException(NOT_VALID);
        } catch (SignatureException e) {
            // Not a signature at all, or an error in the provider, such as hardware. They cannot be told apart
            return new SignatureException(NOT_VALID, e);
        }
    }

    private static KeyAlgorithm algorithmOf(Key key) throws InvalidKeyException {
        String algorithm = key.getAlgorithm();
        return switch (algorithm) {
            case "RSA", "RSASSA-PSS" -> KeyAlgorithm.RSA;
            case "EC" -> KeyAlgorithm.EC;
            case "Ed25519", "EdDSA" -> KeyAlgorithm.ED25519; // EdDSA is the name used by the JDK
            case "MLDSA65-Ed25519-SHA512" -> KeyAlgorithm.ML_DSA_65_ED25519;
            default -> {
                if (MlDsa87.isKey(key)) {
                    yield KeyAlgorithm.ML_DSA_87;
                }
                throw notForSignatures(key);
            }
        };
    }

    private static KeyAlgorithm postQuantumAlgorithmOf(Key key) throws InvalidKeyException {
        Objects.requireNonNull(key, "publicKey cannot be null"); // a private key is checked before

        KeyAlgorithm algorithm = algorithmOf(key);
        return switch (algorithm) {
            case ML_DSA_65_ED25519, ML_DSA_87 -> algorithm;
            default ->
                throw new InvalidKeyException(
                        "The key cannot be used for post-quantum signatures: " + key.getAlgorithm());
        };
    }

    private static InvalidKeyException notForSignatures(Key key) {
        return new InvalidKeyException("The key cannot be used for signatures: " + key.getAlgorithm());
    }

    /**
     * An RSASSA-PSS key can say which parameters it must be used with. They are read here, since BouncyCastle ignores
     * them. Ordinary RSA keys have none.
     */
    private static void requireSha256Pss(Key key) throws InvalidKeyException {
        byte[] encoded = "RSASSA-PSS".equals(key.getAlgorithm()) ? key.getEncoded() : null;
        if (encoded == null) { // also when the key is stored in hardware
            return;
        }
        boolean supported;
        try {
            AlgorithmIdentifier algorithm = key instanceof PrivateKey
                    ? PrivateKeyInfo.getInstance(encoded).getPrivateKeyAlgorithm()
                    : SubjectPublicKeyInfo.getInstance(encoded).getAlgorithm();
            ASN1Encodable parameters = algorithm.getParameters();
            supported = parameters == null || DERNull.INSTANCE.equals(parameters) || isSha256Pss(parameters);
        } catch (IllegalArgumentException | ArithmeticException e) {
            throw new InvalidKeyException("The parameters of the RSASSA-PSS key are not valid", e);
        }
        if (!supported) {
            throw new InvalidKeyException(
                    "The RSASSA-PSS key is for other parameters than those the library uses: SHA-256,"
                            + " MGF1 with SHA-256 and 32 bytes of salt");
        }
    }

    private static boolean isSha256Pss(ASN1Encodable parameters) {
        RSASSAPSSparams pss = RSASSAPSSparams.getInstance(parameters);
        AlgorithmIdentifier mask = pss.getMaskGenAlgorithm();
        return NISTObjectIdentifiers.id_sha256.equals(pss.getHashAlgorithm().getAlgorithm())
                && PKCSObjectIdentifiers.id_mgf1.equals(mask.getAlgorithm())
                && NISTObjectIdentifiers.id_sha256.equals(
                        AlgorithmIdentifier.getInstance(mask.getParameters()).getAlgorithm())
                && pss.getSaltLength().intValueExact() <= PSS_SHA256_PARAMS.getSaltLength() // the key gives the minimum
                && pss.getTrailerField().intValueExact() == PSS_SHA256_PARAMS.getTrailerField();
    }

    private static byte[] signWith(
            Signature signature, AlgorithmParameterSpec parameters, byte[] data, PrivateKey privateKey)
            throws GeneralSecurityException {
        io.github.avec112.security.internal.Validate.strongKey(privateKey);
        signature.initSign(privateKey, RandomSource.get()); // without it, ML-DSA is deterministic
        if (parameters != null) {
            signature.setParameter(parameters); // after the key, which decides the provider, such as the one for an HSM
        }
        signature.update(data);
        return signature.sign();
    }

    /**
     * Determines the ECDSA signature algorithm from the curve of the key. The curve is checked here, and not by the
     * provider, since the providers support different curves, and some report another curve as an invalid signature.
     *
     * @param key the EC key (public or private)
     * @return the signature algorithm name (e.g., "SHA256withECDSA")
     * @throws InvalidKeyException if the key is not an EC key on a supported curve
     */
    @SuppressWarnings("deprecation") // existing P-256 keys keep working
    private static String determineEcdsaAlgorithm(Key key) throws InvalidKeyException {
        ECParameterSpec parameters = ecParametersOf(key);
        if (parameters == null) {
            throw new InvalidKeyException(
                    "The EC key does not say which curve it is on, such as a private key in an HSM."
                            + " Sign with SignatureUtil.signEcdsa(data, privateKey, publicKey)");
        }
        for (EccCurve curve : EccCurve.values()) {
            if (isSameCurve(parameters, CURVES.get(curve))) {
                return switch (curve) {
                    case SECP256R1 -> "SHA256withECDSA";
                    case SECP384R1 -> "SHA384withECDSA";
                    case SECP521R1 -> "SHA512withECDSA";
                };
            }
        }
        throw new InvalidKeyException(
                "The curve of the EC key is not supported. It must be secp256r1, secp384r1 or secp521r1");
    }

    /** Returns null if the key does not say which curve it is on, such as a private key in an HSM. */
    private static ECParameterSpec ecParametersOf(Key key) throws InvalidKeyException {
        if (!"EC".equals(key.getAlgorithm())) {
            throw new InvalidKeyException("Key must be an EC key, but was: " + key.getAlgorithm());
        }
        return key instanceof ECKey ? ((ECKey) key).getParams() : null;
    }

    /** The specs are from different providers, and have no {@code equals}. */
    private static boolean isSameCurve(ECParameterSpec a, ECParameterSpec b) {
        return a != null
                && a.getCurve().equals(b.getCurve())
                && a.getGenerator().equals(b.getGenerator())
                && a.getOrder().equals(b.getOrder())
                && a.getCofactor() == b.getCofactor();
    }

    private static Map<EccCurve, ECParameterSpec> curves() {
        Map<EccCurve, ECParameterSpec> curves = new EnumMap<>(EccCurve.class);
        try {
            for (EccCurve curve : EccCurve.values()) {
                AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC", PROVIDER);
                parameters.init(new ECGenParameterSpec(curve.getCurveName()));
                curves.put(curve, parameters.getParameterSpec(ECParameterSpec.class));
            }
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("BouncyCastle does not support the curves", e);
        }
        return curves;
    }
}
