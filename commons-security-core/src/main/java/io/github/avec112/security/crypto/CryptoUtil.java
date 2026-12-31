package io.github.avec112.security.crypto;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.digest.DigestUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.PasswordTooLongException;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import io.github.avec112.security.crypto.mac.HmacUtil;
import io.github.avec112.security.crypto.password.PasswordEncoderUtil;
import io.github.avec112.security.crypto.pq.PostQuantumCipher;
import io.github.avec112.security.crypto.rsa.RsaCipher;
import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Share;
import io.github.avec112.security.crypto.shamir.Shares;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import io.github.avec112.security.internal.Utf8;
import io.github.avec112.security.internal.Validate;
import io.github.avec112.security.internal.VersionProvider;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import javax.crypto.SecretKey;

/**
 * Utility class providing cryptographic functions such as encryption, decryption, hashing, signature
 * generation/verification, and secret sharing mechanisms. This class covers a wide range of cryptographic
 * operations, including AES encryption, RSA encryption, ECC signatures (Ed25519, ECDSA), ECIES encryption,
 * post-quantum encryption and signatures, Shamir's Secret Sharing, message digests, and hybrid encryption.
 */
public class CryptoUtil {

    /**
     * The version of the commons-security library.
     * This follows semantic versioning (MAJOR.MINOR.PATCH).
     * Should match version inside pom.properties.
     */
    private static final String VERSION = VersionProvider.getVersion();

    private CryptoUtil() {}

    // ========== Symmetric Encryption Methods ==========

    /**
     * Encrypts the provided plaintext using AES encryption with the given password.
     * Deliberately slow, since the key is derived from the password. Use {@link #aesEncrypt(PlainText, SecretKey)} to
     * encrypt many values.
     *
     * @param plainText the plaintext to encrypt
     * @param password the password to use for encryption
     * @return the encrypted ciphertext
     * @throws BadCipherConfigurationException if an error occurs during encryption configuration
     */
    public static CipherText aesEncrypt(PlainText plainText, Password password) throws BadCipherConfigurationException {
        return AesCipher.withDefaults().encrypt(plainText, password);
    }

    /**
     * Decrypts the provided ciphertext using AES decryption with the given password.
     * Deliberately slow, since the key is derived from the password.
     *
     * @param cipherText the ciphertext to be decrypted
     * @param password the password to use for decryption
     * @return the decrypted plaintext
     * @throws BadCipherConfigurationException if an error occurs during decryption configuration
     * @throws BadCipherTextException if the provided ciphertext is invalid or decryption fails
     */
    public static PlainText aesDecrypt(CipherText cipherText, Password password)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().decrypt(cipherText, password);
    }

    /**
     * Encrypts the provided plaintext using AES encryption with the given AES key. This is much faster than with a
     * password, since no key has to be derived. The key must come from {@link KeyGeneratorUtil#generateAesKey()} or
     * {@link KeyStorageUtil}, never from a password or a text. Use {@link #aesEncrypt(PlainText, Password)} for passwords.
     *
     * <p>The IV is random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every program
     * that uses it. Use a {@link KeyRing} to replace it before that.</p>
     *
     * @param plainText the plaintext to encrypt
     * @param key the AES key, for example from {@link KeyGeneratorUtil#generateAesKey()}
     * @return the encrypted ciphertext
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public static CipherText aesEncrypt(PlainText plainText, SecretKey key) throws BadCipherConfigurationException {
        return AesCipher.withDefaults().encrypt(plainText, key);
    }

    /**
     * Decrypts the provided ciphertext using AES decryption with the given AES key.
     *
     * @param cipherText the ciphertext to be decrypted
     * @param key the AES key used for encryption
     * @return the decrypted plaintext
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     * @throws BadCipherTextException if the provided ciphertext is invalid or decryption fails
     */
    public static PlainText aesDecrypt(CipherText cipherText, SecretKey key)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().decrypt(cipherText, key);
    }

    /**
     * Encrypts the provided plaintext using AES encryption with the given AES key, and binds it to a context, such as the
     * table, column and id of a database record. Decryption fails unless the same context is given, so the encrypted text
     * cannot be moved to another record without being detected.
     *
     * <p>The IV is random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every program
     * that uses it. Use a {@link KeyRing} to replace it before that.</p>
     *
     * @param plainText the plaintext to encrypt
     * @param key the AES key, for example from {@link KeyGeneratorUtil#generateAesKey()}
     * @param associatedData the context, such as {@code "customer/email/42"}. It is neither encrypted nor stored, and empty
     *     text is the same as none
     * @return the encrypted ciphertext
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static CipherText aesEncrypt(PlainText plainText, SecretKey key, String associatedData)
            throws BadCipherConfigurationException {
        return AesCipher.withDefaults().withAssociatedData(utf8(associatedData)).encrypt(plainText, key);
    }

    /**
     * Decrypts ciphertext from {@link #aesEncrypt(PlainText, SecretKey, String)}.
     *
     * @param cipherText the ciphertext to be decrypted
     * @param key the AES key used for encryption
     * @param associatedData the same text as when it was encrypted
     * @return the decrypted plaintext
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     * @throws BadCipherTextException if the data is corrupt or altered, or the key or the associated data is wrong
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static PlainText aesDecrypt(CipherText cipherText, SecretKey key, String associatedData)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().withAssociatedData(utf8(associatedData)).decrypt(cipherText, key);
    }

    /**
     * Encrypts bytes using AES encryption with the given AES key. All the data is kept in memory. Use the stream methods
     * of {@link AesCipher} for large files. The key must come from {@link KeyGeneratorUtil#generateAesKey()} or
     * {@link KeyStorageUtil}, never from a password or a text.
     *
     * <p>The IV is random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every program
     * that uses it. Use a {@link KeyRing} to replace it before that.</p>
     *
     * @param data the data to encrypt, can be empty
     * @param key the AES key, for example from {@link KeyGeneratorUtil#generateAesKey()}
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public static byte[] aesEncrypt(byte[] data, SecretKey key) throws BadCipherConfigurationException {
        return AesCipher.withDefaults().encrypt(data, key);
    }

    /**
     * Decrypts bytes created by {@link #aesEncrypt(byte[], SecretKey)}.
     *
     * @param data the encrypted data
     * @param key the AES key used for encryption
     * @return the decrypted data
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     * @throws BadCipherTextException if the data is corrupt or altered, or the key is wrong
     */
    public static byte[] aesDecryptToBytes(byte[] data, SecretKey key)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().decryptToBytes(data, key);
    }

    /**
     * Encrypts bytes using AES encryption with the given AES key, and binds them to a context, as
     * {@link #aesEncrypt(PlainText, SecretKey, String)}. All the data is kept in memory.
     *
     * <p>The IV is random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every program
     * that uses it. Use a {@link KeyRing} to replace it before that.</p>
     *
     * @param data the data to encrypt, can be empty
     * @param key the AES key, for example from {@link KeyGeneratorUtil#generateAesKey()}
     * @param associatedData the context, such as {@code "customer/email/42"}. It is neither encrypted nor stored, and empty
     *     text is the same as none
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static byte[] aesEncrypt(byte[] data, SecretKey key, String associatedData)
            throws BadCipherConfigurationException {
        return AesCipher.withDefaults().withAssociatedData(utf8(associatedData)).encrypt(data, key);
    }

    /**
     * Decrypts bytes created by {@link #aesEncrypt(byte[], SecretKey, String)}.
     *
     * @param data the encrypted data
     * @param key the AES key used for encryption
     * @param associatedData the same text as when it was encrypted
     * @return the decrypted data
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     * @throws BadCipherTextException if the data is corrupt or altered, or the key or the associated data is wrong
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static byte[] aesDecryptToBytes(byte[] data, SecretKey key, String associatedData)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().withAssociatedData(utf8(associatedData)).decryptToBytes(data, key);
    }

    /**
     * Encrypts the provided plaintext using AES encryption with the current key of the key ring. Use a key ring instead of
     * a single key to be able to replace the key later. The IV is random, so one key can encrypt at most 2^32 texts and
     * byte arrays in total, counted over every program that uses it. Add a new current key before that.
     *
     * @param plainText the plaintext to encrypt
     * @param keys the key ring
     * @return the encrypted ciphertext, which includes the id of the key
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public static CipherText aesEncrypt(PlainText plainText, KeyRing keys) throws BadCipherConfigurationException {
        return AesCipher.withDefaults().encrypt(plainText, keys);
    }

    /**
     * Decrypts the provided ciphertext with the key in the key ring that it was encrypted with. Also decrypts ciphertext
     * from {@link #aesEncrypt(PlainText, SecretKey)}, if the key ring has the key.
     *
     * @param cipherText the ciphertext to be decrypted
     * @param keys the key ring
     * @return the decrypted plaintext
     * @throws BadCipherConfigurationException if the key cannot be used
     * @throws BadCipherTextException if the data is corrupt or altered, or the key ring does not have the key
     */
    public static PlainText aesDecrypt(CipherText cipherText, KeyRing keys)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().decrypt(cipherText, keys);
    }

    /**
     * Encrypts the provided plaintext using AES encryption with the current key of the key ring, and binds it to a context,
     * such as the table, column and id of a database record. Decryption fails unless the same context is given, so the
     * encrypted text cannot be moved to another record without being detected.
     *
     * <p>The IV is random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every program
     * that uses it. Add a new current key before that.</p>
     *
     * @param plainText the plaintext to encrypt
     * @param keys the key ring
     * @param associatedData the context, such as {@code "customer/email/42"}. It is neither encrypted nor stored, and empty
     *     text is the same as none
     * @return the encrypted ciphertext, which includes the id of the key
     * @throws BadCipherConfigurationException if the key cannot be used
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static CipherText aesEncrypt(PlainText plainText, KeyRing keys, String associatedData)
            throws BadCipherConfigurationException {
        return AesCipher.withDefaults().withAssociatedData(utf8(associatedData)).encrypt(plainText, keys);
    }

    /**
     * Decrypts ciphertext from {@link #aesEncrypt(PlainText, KeyRing, String)} with the key in the key ring that it was
     * encrypted with. Also decrypts ciphertext from {@link #aesEncrypt(PlainText, SecretKey, String)}, if the key ring has
     * the key.
     *
     * @param cipherText the ciphertext to be decrypted
     * @param keys the key ring
     * @param associatedData the same text as when it was encrypted
     * @return the decrypted plaintext
     * @throws BadCipherConfigurationException if the key cannot be used
     * @throws BadCipherTextException if the data is corrupt or altered, the associated data is wrong, or the key ring does
     *     not have the key
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static PlainText aesDecrypt(CipherText cipherText, KeyRing keys, String associatedData)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().withAssociatedData(utf8(associatedData)).decrypt(cipherText, keys);
    }

    /**
     * Encrypts bytes using AES encryption with the current key of the key ring. All the data is kept in memory. The IV is
     * random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every program that uses
     * it. Add a new current key before that.
     *
     * @param data the data to encrypt, can be empty
     * @param keys the key ring
     * @return the encrypted data, which includes the id of the key
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public static byte[] aesEncrypt(byte[] data, KeyRing keys) throws BadCipherConfigurationException {
        return AesCipher.withDefaults().encrypt(data, keys);
    }

    /**
     * Decrypts bytes with the key in the key ring that they were encrypted with. Also decrypts bytes from
     * {@link #aesEncrypt(byte[], SecretKey)}, if the key ring has the key.
     *
     * @param data the encrypted data
     * @param keys the key ring
     * @return the decrypted data
     * @throws BadCipherConfigurationException if the key cannot be used
     * @throws BadCipherTextException if the data is corrupt or altered, or the key ring does not have the key
     */
    public static byte[] aesDecryptToBytes(byte[] data, KeyRing keys)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().decryptToBytes(data, keys);
    }

    /**
     * Encrypts bytes using AES encryption with the current key of the key ring, and binds them to a context, as
     * {@link #aesEncrypt(PlainText, KeyRing, String)}. All the data is kept in memory.
     *
     * <p>The IV is random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every program
     * that uses it. Add a new current key before that.</p>
     *
     * @param data the data to encrypt, can be empty
     * @param keys the key ring
     * @param associatedData the context, such as {@code "customer/email/42"}. It is neither encrypted nor stored, and empty
     *     text is the same as none
     * @return the encrypted data, which includes the id of the key
     * @throws BadCipherConfigurationException if the key cannot be used
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static byte[] aesEncrypt(byte[] data, KeyRing keys, String associatedData)
            throws BadCipherConfigurationException {
        return AesCipher.withDefaults().withAssociatedData(utf8(associatedData)).encrypt(data, keys);
    }

    /**
     * Decrypts bytes from {@link #aesEncrypt(byte[], KeyRing, String)} with the key in the key ring that they were
     * encrypted with. Also decrypts bytes from {@link #aesEncrypt(byte[], SecretKey, String)}, if the key ring has the key.
     *
     * @param data the encrypted data
     * @param keys the key ring
     * @param associatedData the same text as when it was encrypted
     * @return the decrypted data
     * @throws BadCipherConfigurationException if the key cannot be used
     * @throws BadCipherTextException if the data is corrupt or altered, the associated data is wrong, or the key ring does
     *     not have the key
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static byte[] aesDecryptToBytes(byte[] data, KeyRing keys, String associatedData)
            throws BadCipherConfigurationException, BadCipherTextException {
        return AesCipher.withDefaults().withAssociatedData(utf8(associatedData)).decryptToBytes(data, keys);
    }

    private static byte[] utf8(String associatedData) {
        Validate.nonNull(associatedData, "associatedData");
        return Utf8.encode(associatedData);
    }

    // ========== Asymmetric Encryption Methods ==========

    // RSA Encryption

    /**
     * Encrypts the provided plaintext using RSA encryption with the given public key.
     * Only for small data: at most 190 bytes with a 2048-bit key. Otherwise use
     * {@link #hybridEncrypt(PlainText, PublicKey)}.
     *
     * @param plainText the plaintext to encrypt
     * @param publicKey the public key to use for encryption
     * @return the encrypted ciphertext
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     */
    public static CipherText rsaEncrypt(PlainText plainText, PublicKey publicKey)
            throws BadCipherConfigurationException {
        RsaCipher cipher = RsaCipher.withDefaults();
        return cipher.encrypt(plainText, publicKey);
    }

    /**
     * Decrypts the provided ciphertext using RSA decryption with the given private key.
     *
     * @param cipherText the ciphertext to be decrypted
     * @param privateKey the private key to use for decryption
     * @return the decrypted plaintext
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt or the key is wrong
     */
    public static PlainText rsaDecrypt(CipherText cipherText, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        RsaCipher cipher = RsaCipher.withDefaults();
        return cipher.decrypt(cipherText, privateKey);
    }

    // ECIES Encryption (ECC-based)

    /**
     * Encrypts plain text using ECIES (Elliptic Curve Integrated Encryption Scheme).
     * A key is agreed with ECC, and the data is encrypted with AES-256-GCM, as specified by HPKE (RFC 9180).
     *
     * @param plainText the plain text to encrypt
     * @param publicKey the recipient's EC public key (secp256r1, secp384r1, or secp521r1)
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     */
    public static CipherText eciesEncrypt(PlainText plainText, PublicKey publicKey)
            throws BadCipherConfigurationException {
        return EciesCipher.withDefaults().encrypt(plainText, publicKey);
    }

    /**
     * Decrypts ECIES cipher text using the recipient's private key.
     *
     * @param cipherText the encrypted data
     * @param privateKey the recipient's EC private key
     * @return the decrypted plain text
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt or the key is wrong
     */
    public static PlainText eciesDecrypt(CipherText cipherText, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        return EciesCipher.withDefaults().decrypt(cipherText, privateKey);
    }

    /**
     * Encrypts plain text as {@link #eciesEncrypt(PlainText, PublicKey)}, and binds it to a context, such as a document id.
     * Decryption fails unless the same context is given. It does not show who encrypted the text.
     *
     * @param plainText the plain text to encrypt, can be empty
     * @param publicKey the recipient's EC public key (secp256r1, secp384r1, or secp521r1)
     * @param associatedData the context, such as {@code "customer/email/42"}. It is neither encrypted nor stored, and empty
     *     text is the same as none
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static CipherText eciesEncrypt(PlainText plainText, PublicKey publicKey, String associatedData)
            throws BadCipherConfigurationException {
        return EciesCipher.withDefaults()
                .withAssociatedData(utf8(associatedData))
                .encrypt(plainText, publicKey);
    }

    /**
     * Decrypts cipher text from {@link #eciesEncrypt(PlainText, PublicKey, String)}.
     *
     * @param cipherText the encrypted data
     * @param privateKey the recipient's EC private key
     * @param associatedData the same text as when it was encrypted
     * @return the decrypted plain text
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt or altered, or the key or the associated data is wrong
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static PlainText eciesDecrypt(CipherText cipherText, PrivateKey privateKey, String associatedData)
            throws BadCipherConfigurationException, BadCipherTextException {
        return EciesCipher.withDefaults()
                .withAssociatedData(utf8(associatedData))
                .decrypt(cipherText, privateKey);
    }

    // Post-quantum encryption

    /**
     * Encrypts plain text so that it is also protected against quantum computers. A key is agreed with X-Wing, which
     * combines ML-KEM-768 and X25519, and the data is encrypted with AES-256-GCM.
     *
     * <p>Accepts every type of post-quantum encryption key that the library supports. That is only
     * {@link KeyAlgorithm#X_WING} today, but a later version can accept more. To only accept one, load the key with a
     * {@code KeyAlgorithm}, or check it with {@code KeyStorageUtil.getKeyMetadata()}.</p>
     *
     * @param plainText the plain text to encrypt, can be empty
     * @param publicKey the recipient's public key, see {@link KeyGeneratorUtil#generatePostQuantumEncryptionKeyPair()}
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     */
    public static CipherText postQuantumEncrypt(PlainText plainText, PublicKey publicKey)
            throws BadCipherConfigurationException {
        return PostQuantumCipher.withDefaults().encrypt(plainText, publicKey);
    }

    /**
     * Decrypts cipher text from {@link #postQuantumEncrypt(PlainText, PublicKey)}.
     *
     * @param cipherText the encrypted data
     * @param privateKey the recipient's private key
     * @return the decrypted plain text
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt or the key is wrong
     */
    public static PlainText postQuantumDecrypt(CipherText cipherText, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        return PostQuantumCipher.withDefaults().decrypt(cipherText, privateKey);
    }

    /**
     * Encrypts plain text as {@link #postQuantumEncrypt(PlainText, PublicKey)}, and binds it to a context, such as a document id.
     * Decryption fails unless the same context is given. It does not show who encrypted the text.
     *
     * @param plainText the plain text to encrypt, can be empty
     * @param publicKey the recipient's public key, see {@link KeyGeneratorUtil#generatePostQuantumEncryptionKeyPair()}
     * @param associatedData the context, such as {@code "customer/email/42"}. It is neither encrypted nor stored, and empty
     *     text is the same as none
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static CipherText postQuantumEncrypt(PlainText plainText, PublicKey publicKey, String associatedData)
            throws BadCipherConfigurationException {
        return PostQuantumCipher.withDefaults()
                .withAssociatedData(utf8(associatedData))
                .encrypt(plainText, publicKey);
    }

    /**
     * Decrypts cipher text from {@link #postQuantumEncrypt(PlainText, PublicKey, String)}.
     *
     * @param cipherText the encrypted data
     * @param privateKey the recipient's private key
     * @param associatedData the same text as when it was encrypted
     * @return the decrypted plain text
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt or altered, or the key or the associated data is wrong
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static PlainText postQuantumDecrypt(CipherText cipherText, PrivateKey privateKey, String associatedData)
            throws BadCipherConfigurationException, BadCipherTextException {
        return PostQuantumCipher.withDefaults()
                .withAssociatedData(utf8(associatedData))
                .decrypt(cipherText, privateKey);
    }

    // ========== Shamir's Secret Sharing Methods ==========

    /**
     * Splits a secret into multiple shares using Shamir's Secret Sharing scheme.
     *
     * @param secret the secret to be divided into shares
     * @param totalShares the total number of shares to generate
     * @param threshold the minimum number of shares required to reconstruct the secret
     * @return a {@code Shares} object containing the generated shares
     */
    public static Shares splitSecret(Secret secret, int totalShares, int threshold) {
        return Shamir.splitSecret(secret, totalShares, threshold);
    }

    /**
     * Reconstructs a secret using Shamir's Secret Sharing scheme from the provided shares.
     *
     * @param shares the shares to be combined to reconstruct the secret
     * @return the reconstructed secret
     */
    public static Secret combineShares(Share... shares) {
        return Shamir.combineShares(shares);
    }

    /**
     * Splits a secret that is not text, such as a key, into multiple shares.
     *
     * @param secret the secret to be divided into shares
     * @param totalShares the total number of shares to generate
     * @param threshold the minimum number of shares required to reconstruct the secret
     * @return a {@code Shares} object containing the generated shares
     */
    public static Shares splitSecret(byte[] secret, int totalShares, int threshold) {
        return Shamir.splitSecret(secret, totalShares, threshold);
    }

    /**
     * Reconstructs a secret that is not text, such as a key, from the provided shares.
     *
     * @param shares the shares to be combined to reconstruct the secret
     * @return the reconstructed secret
     */
    public static byte[] combineSharesToBytes(Share... shares) {
        return Shamir.combineSharesToBytes(shares);
    }

    // ========== Digest Methods ==========

    /**
     * Creates a SHA-512/256 digest of the given bytes.
     *
     * @param data the data to digest, can be empty
     * @return the digest as a byte array
     */
    public static byte[] digest(byte[] data) {
        return DigestUtil.digest(data);
    }

    /**
     * Creates a SHA-512/256 digest of a stream, such as a large file. The stream is not closed.
     *
     * @param data the data to digest, can be empty
     * @return the digest as a byte array
     * @throws IOException if reading fails
     */
    public static byte[] digest(InputStream data) throws IOException {
        return DigestUtil.digest(data);
    }

    /**
     * Creates a SHA-512/256 digest of the given bytes, encoded as Base64.
     *
     * @param data the data to digest, can be empty
     * @return the Base64-encoded digest
     */
    public static String base64Digest(byte[] data) {
        return DigestUtil.base64Digest(data);
    }

    /**
     * Creates a SHA-512/256 digest of the given bytes, encoded as hexadecimal.
     *
     * @param data the data to digest, can be empty
     * @return the hex-encoded digest
     */
    public static String hexDigest(byte[] data) {
        return DigestUtil.hexDigest(data);
    }

    /**
     * Creates a SHA-512/256 digest of the given data.
     *
     * @param data the text to digest, can be empty
     * @return the digest as a byte array
     */
    public static byte[] digest(String data) {
        return DigestUtil.digest(data);
    }

    /**
     * Creates a SHA-512/256 digest of the given data, encoded as Base64.
     *
     * @param data the text to digest, can be empty
     * @return the Base64-encoded digest
     */
    public static String base64Digest(String data) {
        return DigestUtil.base64Digest(data);
    }

    /**
     * Creates a SHA-512/256 digest of the given data, encoded as hexadecimal.
     *
     * @param data the text to digest, can be empty
     * @return the hex-encoded digest
     */
    public static String hexDigest(String data) {
        return DigestUtil.hexDigest(data);
    }

    // ========== HMAC Methods ==========

    /**
     * Creates an HMAC-SHA256 of the given data, which shows that it has not been altered by anyone without the key.
     *
     * @param data the text, can be empty
     * @param key the secret key, for example from {@link KeyGeneratorUtil#generateHmacKey()}
     * @return the HMAC as a byte array
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static byte[] hmac(String data, SecretKey key) throws GeneralSecurityException {
        return HmacUtil.hmac(data, key);
    }

    /**
     * Creates an HMAC-SHA256 of the given bytes, which shows that they have not been altered by anyone without the key.
     *
     * @param data the data, can be empty
     * @param key the secret key, for example from {@link KeyGeneratorUtil#generateHmacKey()}
     * @return the HMAC as a byte array
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static byte[] hmac(byte[] data, SecretKey key) throws GeneralSecurityException {
        return HmacUtil.hmac(data, key);
    }

    /**
     * Requires that an HMAC-SHA256 of the given data is valid. Prefer this to
     * {@link #verifyHmac(byte[], String, SecretKey)}, since the result cannot be ignored by mistake.
     *
     * @param hmac the HMAC to verify
     * @param data the original data, can be empty
     * @param key the secret key
     * @throws SignatureException if the HMAC is not valid
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static void requireValidHmac(byte[] hmac, String data, SecretKey key) throws GeneralSecurityException {
        HmacUtil.requireValid(hmac, data, key);
    }

    /**
     * Requires that an HMAC-SHA256 of the given bytes is valid. Prefer this to
     * {@link #verifyHmac(byte[], byte[], SecretKey)}, since the result cannot be ignored by mistake.
     *
     * @param hmac the HMAC to verify
     * @param data the original data, can be empty
     * @param key the secret key
     * @throws SignatureException if the HMAC is not valid
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static void requireValidHmac(byte[] hmac, byte[] data, SecretKey key) throws GeneralSecurityException {
        HmacUtil.requireValid(hmac, data, key);
    }

    /**
     * Verifies an HMAC-SHA256 of the given data.
     *
     * @param hmac the HMAC to verify
     * @param data the original data, can be empty
     * @param key the secret key
     * @return true if the HMAC is valid, false otherwise
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static boolean verifyHmac(byte[] hmac, String data, SecretKey key) throws GeneralSecurityException {
        return HmacUtil.verify(hmac, data, key);
    }

    /**
     * Verifies an HMAC-SHA256 of the given bytes.
     *
     * @param hmac the HMAC to verify
     * @param data the original data, can be empty
     * @param key the secret key
     * @return true if the HMAC is valid, false otherwise
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static boolean verifyHmac(byte[] hmac, byte[] data, SecretKey key) throws GeneralSecurityException {
        return HmacUtil.verify(hmac, data, key);
    }

    // ========== Signature Methods ==========

    // Algorithm chosen from the key

    /**
     * Signs the given data with the algorithm of the key: RSASSA-PSS, ECDSA, Ed25519 or
     * post-quantum.
     *
     * @param data       the text to sign, can be empty
     * @param privateKey the private key to use for signing
     * @return the signature as a byte array
     * @throws GeneralSecurityException if an error occurs during signing
     */
    public static byte[] sign(String data, PrivateKey privateKey) throws GeneralSecurityException {
        return SignatureUtil.sign(data, privateKey);
    }

    /**
     * Signs the given bytes with the algorithm of the key: RSASSA-PSS, ECDSA, Ed25519 or
     * post-quantum.
     *
     * @param data       the data to sign, can be empty
     * @param privateKey the private key to use for signing
     * @return the signature as a byte array
     * @throws GeneralSecurityException if an error occurs during signing
     */
    public static byte[] sign(byte[] data, PrivateKey privateKey) throws GeneralSecurityException {
        return SignatureUtil.sign(data, privateKey);
    }

    /**
     * Requires that a signature for the given data is valid, with the algorithm of the key: RSASSA-PSS, ECDSA, Ed25519 or
     * post-quantum. Prefer this to {@link #verify(byte[], String, PublicKey)}, since the result cannot be ignored by
     * mistake.
     *
     * @param signature the signature to verify
     * @param data      the original data, can be empty
     * @param publicKey the public key to use for verification
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if an error occurs during verification, for example because of the key type
     */
    public static void requireValidSignature(byte[] signature, String data, PublicKey publicKey)
            throws GeneralSecurityException {
        SignatureUtil.requireValid(signature, data, publicKey);
    }

    /**
     * Requires that a signature for the given bytes is valid, with the algorithm of the key: RSASSA-PSS, ECDSA, Ed25519 or
     * post-quantum. Prefer this to {@link #verify(byte[], byte[], PublicKey)}, since the result cannot be ignored by
     * mistake.
     *
     * @param signature the signature to verify
     * @param data      the original data, can be empty
     * @param publicKey the public key to use for verification
     * @throws SignatureException if the signature is not valid
     * @throws GeneralSecurityException if an error occurs during verification, for example because of the key type
     */
    public static void requireValidSignature(byte[] signature, byte[] data, PublicKey publicKey)
            throws GeneralSecurityException {
        SignatureUtil.requireValid(signature, data, publicKey);
    }

    /**
     * Verifies a signature for the given data with the algorithm of the key: RSASSA-PSS, ECDSA, Ed25519 or
     * post-quantum.
     *
     * @param signature the signature to verify
     * @param data      the original data, can be empty
     * @param publicKey the public key to use for verification
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if an error occurs during verification
     */
    public static boolean verify(byte[] signature, String data, PublicKey publicKey) throws GeneralSecurityException {
        return SignatureUtil.verify(signature, data, publicKey);
    }

    /**
     * Verifies a signature for the given bytes with the algorithm of the key: RSASSA-PSS, ECDSA, Ed25519 or
     * post-quantum.
     *
     * @param signature the signature to verify
     * @param data      the original data, can be empty
     * @param publicKey the public key to use for verification
     * @return true if the signature is valid, false otherwise
     * @throws GeneralSecurityException if an error occurs during verification
     */
    public static boolean verify(byte[] signature, byte[] data, PublicKey publicKey) throws GeneralSecurityException {
        return SignatureUtil.verify(signature, data, publicKey);
    }

    // ========== Hybrid Encryption Methods ==========

    /**
     * Performs hybrid encryption on the given plaintext using the provided public key.
     * This combines RSA encryption (for the symmetric key) with AES-GCM encryption (for the data).
     *
     * @param plainText the plaintext to encrypt
     * @param publicKey the public key to use for encrypting the symmetric key
     * @return a HybridEncryptionResult containing the encrypted data and metadata
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     */
    public static HybridEncryptionResult hybridEncrypt(PlainText plainText, PublicKey publicKey)
            throws BadCipherConfigurationException {
        return HybridCipher.withDefaults().encrypt(plainText, publicKey);
    }

    /**
     * Decrypts data encrypted using hybrid encryption.
     *
     * @param result     the HybridEncryptionResult containing the encrypted data and metadata
     * @param privateKey the private key to use for decrypting the symmetric key
     * @return the decrypted plaintext
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt or the key is wrong
     */
    public static PlainText hybridDecrypt(HybridEncryptionResult result, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        return HybridCipher.withDefaults().decrypt(result, privateKey);
    }

    /**
     * Performs hybrid encryption as {@link #hybridEncrypt(PlainText, PublicKey)}, and binds the result to a context, such
     * as a document id. Decryption fails unless the same context is given. It does not show who encrypted the text.
     *
     * @param plainText the plaintext to encrypt
     * @param publicKey the RSA public key of the recipient
     * @param associatedData the context, such as {@code "customer/email/42"}. It is neither encrypted nor stored, and empty
     *     text is the same as none
     * @return a HybridEncryptionResult containing the encrypted data and metadata, but not the associated data
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static HybridEncryptionResult hybridEncrypt(PlainText plainText, PublicKey publicKey, String associatedData)
            throws BadCipherConfigurationException {
        return HybridCipher.withDefaults()
                .withAssociatedData(utf8(associatedData))
                .encrypt(plainText, publicKey);
    }

    /**
     * Decrypts the result of {@link #hybridEncrypt(PlainText, PublicKey, String)}.
     *
     * @param result the HybridEncryptionResult containing the encrypted data and metadata
     * @param privateKey the RSA private key of the recipient
     * @param associatedData the same text as when it was encrypted
     * @return the decrypted plaintext
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt or altered, or the key or the associated data is wrong
     * @throws IllegalArgumentException if the associated data is not valid Unicode
     */
    public static PlainText hybridDecrypt(HybridEncryptionResult result, PrivateKey privateKey, String associatedData)
            throws BadCipherConfigurationException, BadCipherTextException {
        return HybridCipher.withDefaults()
                .withAssociatedData(utf8(associatedData))
                .decrypt(result, privateKey);
    }

    // ========== Password Encoding Methods ==========

    /**
     * Encodes a raw password using the default password encoder (ARGON2).
     * The encoded password can be safely stored and later used for matching.
     *
     * @param rawPassword the raw password to encode
     * @return the encoded password string
     */
    public static String encodePassword(Password rawPassword) {
        return PasswordEncoderUtil.encode(rawPassword);
    }

    /**
     * Matches a raw password against an encoded password.
     * Automatically detects the encoder type from the {id} prefix in the encoded password.
     *
     * @param rawPassword     the raw password to check; a blank password never matches
     * @param encodedPassword the encoded password to match against
     * @return true if the passwords match, false otherwise
     * @throws IllegalArgumentException if the encoded password doesn't have a valid prefix
     */
    public static boolean matchesPassword(Password rawPassword, String encodedPassword) {
        return PasswordEncoderUtil.matches(rawPassword, encodedPassword);
    }

    /**
     * Checks if an encoded password needs to be upgraded to the default algorithm (ARGON2) with the current parameters.
     *
     * @param encodedPassword the currently encoded password
     * @return true if the password should be re-encoded with ARGON2
     * @throws IllegalArgumentException if the encoded password doesn't have a valid prefix
     */
    public static boolean needsPasswordUpgrade(String encodedPassword) {
        return PasswordEncoderUtil.needsUpgrade(encodedPassword);
    }

    /**
     * Upgrades an encoded password to the default encoder type (ARGON2).
     * This method verifies the raw password against the old encoded password,
     * and if valid, re-encodes it with ARGON2.
     *
     * <p>A BCrypt hash can only confirm the first 72 bytes of the password in UTF-8. A longer password is rejected, since a
     * typing error after that would become a part of the new password. Keep the old hash, and let the user choose a new
     * password.</p>
     *
     * @param rawPassword the plaintext password to verify and re-encode
     * @param oldEncodedPassword the currently encoded password
     * @return the newly encoded password with ARGON2
     * @throws PasswordTooLongException if the password matches, but the old type is BCRYPT, and the password has more than 72
     *     bytes in UTF-8
     * @throws IllegalArgumentException if the raw password does not match the old encoded password, or the old encoded
     *     password is damaged
     */
    public static String upgradePassword(Password rawPassword, String oldEncodedPassword) {
        return PasswordEncoderUtil.upgradePassword(rawPassword, oldEncodedPassword);
    }

    /**
     * Retrieves the current version of the CryptoUtil utility.
     *
     * @return a string representing the version of the CryptoUtil utility
     */
    public static String getVersion() {
        return VERSION;
    }
}
