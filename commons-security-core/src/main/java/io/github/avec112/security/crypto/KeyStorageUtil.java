package io.github.avec112.security.crypto;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import io.github.avec112.security.internal.MlDsa87;
import io.github.avec112.security.internal.PemBlock;
import io.github.avec112.security.internal.TemporaryFile;
import io.github.avec112.security.internal.Validate;
import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.CopyOption;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemLoopException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.*;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Value;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/**
 * Utility class for storing and loading cryptographic keys, and converting them between formats. Use
 * {@link KeyGeneratorUtil} to generate keys.
 *
 * Supports RSA, EC (ECDSA/ECIES), Ed25519, post-quantum, and symmetric AES and HMAC keys.
 *
 * ML-DSA-87 private keys are written in the form that the key has: a seed, an expanded key or both. All three can be read.
 * Keys from {@link KeyGeneratorUtil#generateMlDsa87KeyPair()} only have the seed.
 *
 * Files with private keys and AES keys, encrypted or not, are only accessible to the owner. On file systems without
 * POSIX permissions, such as on Windows, the permissions are inherited from the directory. On macOS, ACLs that the
 * directory gives to new files still apply.
 *
 * An existing file is never replaced, unless {@link StandardCopyOption#REPLACE_EXISTING} is given. Without it, saving
 * throws {@link FileAlreadyExistsException}, since a lost key cannot be recreated. If several threads or programs save to
 * the same new file at the same time, one of them succeeds. With POSIX on a file system without hard links, such as FAT,
 * the last one can replace the others.
 *
 * All files, also those with public keys, are written to a temporary file in the same directory, so the user must be able
 * to create files there. The content is written to the disk before the file is moved into place. An existing file is
 * replaced in one step, so that the old or the new key is always there. If the file system cannot do that, saving fails,
 * and the old key is kept. If the path is a symbolic link, the file that it points to is created or replaced.
 *
 * A replaced file is a new file. A hard link to the old file still has the old key. A file with a private key or an AES or
 * HMAC key gets the permissions of a new file, so a read-only file becomes writable, and the group loses access. Other
 * access rules, such as ACLs, are not copied. Anyone who can change the directory can replace the files in it, so it must
 * be trusted.
 *
 * Windows does not replace a file that is read-only, or that another program has open, and does not move the new file
 * while another program reads it. If a file is open, saving waits for up to a second. It then fails, and the old key is
 * kept.
 */
public class KeyStorageUtil extends BouncyCastleProviderInitializer {

    private static final ASN1ObjectIdentifier ED25519_ID = new ASN1ObjectIdentifier("1.3.101.112"); // RFC 8410
    private static final ASN1ObjectIdentifier X_WING_ID =
            new ASN1ObjectIdentifier("1.3.6.1.4.1.62253.25722"); // draft-connolly-cfrg-xwing-kem
    private static final ASN1ObjectIdentifier ML_DSA_65_ED25519_ID =
            new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.48"); // RFC 10073

    private static final String PRIVATE_KEY = "PRIVATE KEY";
    private static final String ENCRYPTED_PRIVATE_KEY = "ENCRYPTED PRIVATE KEY";
    private static final String PUBLIC_KEY = "PUBLIC KEY";
    private static final String TEMPORARY_PREFIX = ".key";
    private static final int MAX_LINKS = 40; // the same as Linux
    private static final int MINIMUM_HMAC_KEY_BYTES = 16;
    private static final int ED25519_BITS = 256;

    private KeyStorageUtil() {}

    // ========== Asymmetric Key Pair Storage (PEM Format) ==========

    /**
     * Saves a private key to disk in PKCS#8 PEM format (unencrypted).
     *
     * WARNING: Stores private key without password protection. Use savePrivateKeyEncrypted() for production.
     *
     * @param privateKey the private key to save
     * @param filePath path where to save the key
     * @param options {@link StandardCopyOption#REPLACE_EXISTING} to replace an existing file. No other option is allowed
     * @throws FileAlreadyExistsException if the file exists, and {@code REPLACE_EXISTING} is not given
     * @throws IOException if the file cannot be written
     * @throws IllegalArgumentException if the key cannot be exported, such as one in an HSM
     */
    public static void savePrivateKey(PrivateKey privateKey, Path filePath, CopyOption... options) throws IOException {
        writeSecret(filePath, privateKeyToPem(privateKey), options);
    }

    /**
     * Saves a private key to disk in encrypted PKCS#8 PEM format, which OpenSSL and others can also read.
     *
     * @param privateKey the private key to save
     * @param password password for encryption, cannot be blank
     * @param filePath path where to save the key
     * @param options {@link StandardCopyOption#REPLACE_EXISTING} to replace an existing file. No other option is allowed
     * @throws FileAlreadyExistsException if the file exists, and {@code REPLACE_EXISTING} is not given
     * @throws IOException if the file cannot be written
     * @throws BadCipherConfigurationException if encryption fails
     * @throws IllegalArgumentException if the key cannot be exported, such as one in an HSM
     */
    public static void savePrivateKeyEncrypted(
            PrivateKey privateKey, Password password, Path filePath, CopyOption... options)
            throws IOException, BadCipherConfigurationException {
        writeSecret(filePath, privateKeyToPem(privateKey, password), options);
    }

    /**
     * Saves a public key to disk in X.509 PEM format.
     *
     * <p>With {@code REPLACE_EXISTING}, an existing file is replaced, also if it is read-only (except on Windows). The new
     * file gets the same POSIX permissions and group. If that is not allowed, saving fails and the existing file is kept.
     * The owner is the user who saves the key.</p>
     *
     * @param publicKey the public key to save
     * @param filePath path where to save the key
     * @param options {@link StandardCopyOption#REPLACE_EXISTING} to replace an existing file. No other option is allowed
     * @throws FileAlreadyExistsException if the file exists, and {@code REPLACE_EXISTING} is not given
     * @throws IOException if the file cannot be written, or the group cannot be kept
     */
    public static void savePublicKey(PublicKey publicKey, Path filePath, CopyOption... options) throws IOException {
        writePublic(filePath, publicKeyToPem(publicKey), options);
    }

    // ========== Asymmetric Key Loading ==========

    /**
     * Loads a private key from disk (unencrypted PKCS#8 PEM format). The file says which algorithm the key is for.
     *
     * @param filePath path to the private key file
     * @return loaded PrivateKey
     * @throws IOException if the file cannot be read
     * @throws GeneralSecurityException if the file is not a supported, unencrypted private key
     */
    public static PrivateKey loadPrivateKey(Path filePath) throws IOException, GeneralSecurityException {
        return privateKeyFromPem(readKey(filePath));
    }

    /**
     * Loads a private key from disk (encrypted PKCS#8 PEM format). The file says which algorithm the key is for. Supports
     * the same files as {@link #loadPrivateKeyEncrypted(Path, Password, KeyAlgorithm)}.
     *
     * <p>The format does not guarantee that altered data is detected. It can in some cases be loaded as a different key.</p>
     *
     * @param filePath path to the private key file
     * @param password password for decryption
     * @return loaded PrivateKey
     * @throws IOException if the file cannot be read
     * @throws BadCipherTextException if the file is not an encrypted private key, or the password is wrong
     * @throws BadCipherConfigurationException if the file uses an unsupported encryption
     * @throws GeneralSecurityException if the key is for an unsupported algorithm
     */
    public static PrivateKey loadPrivateKeyEncrypted(Path filePath, Password password)
            throws IOException, GeneralSecurityException {
        return privateKeyFromPem(readEncryptedKey(filePath), password);
    }

    /**
     * Loads a public key from disk (X.509 PEM format). The file says which algorithm the key is for.
     *
     * @param filePath path to the public key file
     * @return loaded PublicKey
     * @throws IOException if the file cannot be read
     * @throws GeneralSecurityException if the file is not a supported public key
     */
    public static PublicKey loadPublicKey(Path filePath) throws IOException, GeneralSecurityException {
        return publicKeyFromPem(readKey(filePath));
    }

    /**
     * Loads a private key from disk (unencrypted PKCS#8 PEM format).
     *
     * @param filePath path to the private key file
     * @param algorithm the only algorithm to accept
     * @return loaded PrivateKey
     */
    public static PrivateKey loadPrivateKey(Path filePath, KeyAlgorithm algorithm)
            throws IOException, GeneralSecurityException {
        String pem = readKey(filePath);
        return toPrivateKey(privateKeyBytes(pem), algorithm);
    }

    /**
     * Loads a private key from disk (encrypted PKCS#8 PEM format). Supports files from savePrivateKeyEncrypted(), and
     * from other tools that use PBES2 with PBKDF2, HMAC-SHA256 and AES-256-CBC. Files from other tools can use far fewer
     * iterations, such as 2048 by default in OpenSSL. Save the key again with savePrivateKeyEncrypted() to get 600 000.
     *
     * <p>The format does not guarantee that altered data is detected. It can in some cases be loaded as a different key.</p>
     *
     * @param filePath path to the private key file
     * @param password password for decryption
     * @param algorithm the only algorithm to accept
     * @return loaded PrivateKey
     * @throws IOException if the file cannot be read
     * @throws BadCipherTextException if the file is not an encrypted private key, or the password is wrong
     * @throws BadCipherConfigurationException if the file uses an unsupported algorithm
     * @throws GeneralSecurityException if the key does not match the algorithm
     */
    public static PrivateKey loadPrivateKeyEncrypted(Path filePath, Password password, KeyAlgorithm algorithm)
            throws IOException, BadCipherConfigurationException, BadCipherTextException, GeneralSecurityException {
        String pem = readEncryptedKey(filePath);
        return toPrivateKey(EncryptedPrivateKey.decrypt(encryptedPrivateKeyBytes(pem), password), algorithm);
    }

    /** Clears {@code keyBytes}. */
    private static PrivateKey toPrivateKey(byte[] keyBytes, KeyAlgorithm algorithm) throws GeneralSecurityException {
        try {
            AlgorithmIdentifier found;
            try {
                found = PrivateKeyInfo.getInstance(keyBytes).getPrivateKeyAlgorithm();
            } catch (RuntimeException e) {
                found = null; // the KeyFactory rejects it
            }
            requireAlgorithm(found, algorithm);
            KeyFactory keyFactory = KeyFactory.getInstance(algorithm.getAlgorithmName(), PROVIDER);
            return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    /**
     * Loads a public key from disk (X.509 PEM format).
     *
     * @param filePath path to the public key file
     * @param algorithm the only algorithm to accept
     * @return loaded PublicKey
     */
    public static PublicKey loadPublicKey(Path filePath, KeyAlgorithm algorithm)
            throws IOException, GeneralSecurityException {
        String pem = readKey(filePath);
        return toPublicKey(publicKeyBytes(pem), algorithm);
    }

    // ========== Symmetric Key Storage ==========

    /**
     * Saves an AES key to disk (Base64 encoded, unencrypted).
     *
     * WARNING: Stores key in plaintext. Use saveAesKeyEncrypted() for production.
     *
     * @param secretKey the AES key to save
     * @param filePath path where to save the key
     * @param options {@link StandardCopyOption#REPLACE_EXISTING} to replace an existing file. No other option is allowed
     * @throws FileAlreadyExistsException if the file exists, and {@code REPLACE_EXISTING} is not given
     * @throws IOException if the file cannot be written
     * @throws IllegalArgumentException if the key is not an AES key of 128, 192 or 256 bits, or cannot be exported
     */
    public static void saveAesKey(SecretKey secretKey, Path filePath, CopyOption... options) throws IOException {
        saveSecretKey(requireAesKey(secretKey), filePath, options);
    }

    /**
     * Saves an AES key to disk with password-based encryption.
     *
     * @param secretKey the AES key to save
     * @param password password for encryption
     * @param filePath path where to save the encrypted key
     * @param options {@link StandardCopyOption#REPLACE_EXISTING} to replace an existing file. No other option is allowed
     * @throws FileAlreadyExistsException if the file exists, and {@code REPLACE_EXISTING} is not given
     * @throws IOException if the file cannot be written
     * @throws BadCipherConfigurationException if encryption fails
     * @throws IllegalArgumentException if the key is not an AES key of 128, 192 or 256 bits, or cannot be exported
     */
    public static void saveAesKeyEncrypted(SecretKey secretKey, Password password, Path filePath, CopyOption... options)
            throws IOException, BadCipherConfigurationException {
        saveSecretKeyEncrypted(requireAesKey(secretKey), password, filePath, options);
    }

    /**
     * Loads an AES key from disk (unencrypted).
     *
     * @param filePath path to the key file
     * @return loaded SecretKey
     * @throws IOException if the file cannot be read
     * @throws InvalidKeySpecException if the file is empty, encrypted, in PEM format, not text or not valid Base64
     */
    public static SecretKey loadAesKey(Path filePath) throws IOException, InvalidKeySpecException {
        return loadSecretKey(filePath, "AES");
    }

    /**
     * Loads an encrypted AES key from disk.
     *
     * @param filePath path to the encrypted key file
     * @param password password for decryption
     * @return loaded SecretKey
     * @throws IOException if the file cannot be read
     * @throws BadCipherTextException if the file is corrupt or the password is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public static SecretKey loadAesKeyEncrypted(Path filePath, Password password)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        return loadSecretKeyEncrypted(filePath, password, "AES");
    }

    /**
     * Saves an HMAC key to disk (Base64 encoded, unencrypted).
     *
     * WARNING: Stores key in plaintext. Use saveHmacKeyEncrypted() unless the file is protected in another way.
     *
     * @param secretKey the HMAC key to save
     * @param filePath path where to save the key
     * @param options {@link StandardCopyOption#REPLACE_EXISTING} to replace an existing file. No other option is allowed
     * @throws FileAlreadyExistsException if the file exists, and {@code REPLACE_EXISTING} is not given
     * @throws IOException if the file cannot be written
     * @throws IllegalArgumentException if the key is not an HMAC-SHA256 key of at least 128 bits, or cannot be exported
     */
    public static void saveHmacKey(SecretKey secretKey, Path filePath, CopyOption... options) throws IOException {
        saveSecretKey(requireHmacKey(secretKey), filePath, options);
    }

    /**
     * Saves an HMAC key to disk with password-based encryption.
     *
     * @param secretKey the HMAC key to save
     * @param password password for encryption
     * @param filePath path where to save the encrypted key
     * @param options {@link StandardCopyOption#REPLACE_EXISTING} to replace an existing file. No other option is allowed
     * @throws FileAlreadyExistsException if the file exists, and {@code REPLACE_EXISTING} is not given
     * @throws IOException if the file cannot be written
     * @throws BadCipherConfigurationException if encryption fails
     * @throws IllegalArgumentException if the key is not an HMAC-SHA256 key of at least 128 bits, or cannot be exported
     */
    public static void saveHmacKeyEncrypted(
            SecretKey secretKey, Password password, Path filePath, CopyOption... options)
            throws IOException, BadCipherConfigurationException {
        saveSecretKeyEncrypted(requireHmacKey(secretKey), password, filePath, options);
    }

    /**
     * Loads an HMAC key from disk (unencrypted).
     *
     * @param filePath path to the key file
     * @return loaded SecretKey
     * @throws IOException if the file cannot be read
     * @throws InvalidKeySpecException if the file is empty, encrypted, in PEM format, not text or not valid Base64
     */
    public static SecretKey loadHmacKey(Path filePath) throws IOException, InvalidKeySpecException {
        return loadSecretKey(filePath, "HmacSHA256");
    }

    /**
     * Loads an encrypted HMAC key from disk.
     *
     * @param filePath path to the encrypted key file
     * @param password password for decryption
     * @return loaded SecretKey
     * @throws IOException if the file cannot be read
     * @throws BadCipherTextException if the file is corrupt or the password is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public static SecretKey loadHmacKeyEncrypted(Path filePath, Password password)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        return loadSecretKeyEncrypted(filePath, password, "HmacSHA256");
    }

    /**
     * The file does not say what the key is for, so this is the only place where a mix-up can be detected. Loading does
     * not check the length, since 0.10.0 could save other lengths and encrypt streams with them.
     */
    private static byte[] requireAesKey(SecretKey secretKey) {
        byte[] encoded = requireValue(secretKey, "AES".equalsIgnoreCase(secretKey.getAlgorithm()), "an AES key");
        int length = encoded.length;
        if (length != 16 && length != 24 && length != 32) {
            throw new IllegalArgumentException("The AES key must be 128, 192 or 256 bits");
        }
        return encoded;
    }

    private static byte[] requireHmacKey(SecretKey secretKey) {
        String algorithm = secretKey.getAlgorithm();
        try {
            Validate.notForOtherHmac(secretKey);
        } catch (InvalidKeyException e) {
            throw new IllegalArgumentException(e.getMessage(), e);
        }
        byte[] encoded = requireValue(
                secretKey, algorithm != null && algorithm.regionMatches(true, 0, "Hmac", 0, 4), "an HMAC key");
        if (encoded.length < MINIMUM_HMAC_KEY_BYTES) {
            throw new IllegalArgumentException(
                    "The HMAC key must have at least " + MINIMUM_HMAC_KEY_BYTES * Byte.SIZE + " bits");
        }
        return encoded;
    }

    private static byte[] requireValue(SecretKey secretKey, boolean rightType, String type) {
        if (!rightType) {
            throw new IllegalArgumentException("The key must be " + type + ", but was: " + secretKey.getAlgorithm());
        }
        byte[] encoded = copyOfEncoded(secretKey);
        if (encoded == null) {
            throw new IllegalArgumentException("The key cannot be exported, such as one in an HSM");
        }
        return encoded;
    }

    /** Clears {@code key}. */
    private static void saveSecretKey(byte[] key, Path filePath, CopyOption... options) throws IOException {
        writeSecret(filePath, encodeSecretKey(key), options);
    }

    /** Clears {@code key}. */
    private static void saveSecretKeyEncrypted(byte[] key, Password password, Path filePath, CopyOption... options)
            throws IOException, BadCipherConfigurationException {
        PlainText keyData = new PlainText(encodeSecretKey(key));
        CipherText encrypted = CryptoUtil.aesEncrypt(keyData, password);
        writeSecret(filePath, encrypted.getValue(), options);
    }

    private static String encodeSecretKey(byte[] key) {
        try {
            return EncodingUtil.base64Encode(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static SecretKey loadSecretKey(Path filePath, String algorithm)
            throws IOException, InvalidKeySpecException {
        String encoded = readKey(filePath);
        // Neither is valid Base64, but the message says what is wrong
        if (encoded.contains(".") || encoded.contains("-----BEGIN")) {
            throw new InvalidKeySpecException(
                    "The file is encrypted or in PEM format, and not an unencrypted secret key");
        }
        if (encoded.isBlank()) {
            throw new InvalidKeySpecException("The file does not contain a key");
        }
        try {
            return decodeSecretKey(encoded, algorithm);
        } catch (IllegalArgumentException e) {
            throw new InvalidKeySpecException("The file is damaged, or does not contain a secret key", e);
        }
    }

    private static SecretKey decodeSecretKey(String base64, String algorithm) {
        byte[] decoded = EncodingUtil.base64Decode(base64);
        try {
            return new SecretKeySpec(decoded, algorithm); // makes its own copy
        } finally {
            Arrays.fill(decoded, (byte) 0);
        }
    }

    private static SecretKey loadSecretKeyEncrypted(Path filePath, Password password, String algorithm)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        String cipherText = readEncryptedKey(filePath);
        if (cipherText.isBlank()) {
            throw new BadCipherTextException("The file does not contain a key");
        }
        PlainText decrypted = CryptoUtil.aesDecrypt(new CipherText(cipherText), password);
        try {
            return decodeSecretKey(decrypted.getValue(), algorithm);
        } catch (IllegalArgumentException e) {
            throw new BadCipherTextException("The encrypted data is not a secret key", e);
        }
    }

    /**
     * Code that catches {@code IOException} to mean that there is no key yet must not also catch a damaged key file, so
     * a file that is not UTF-8 gives the same exception as other wrong content.
     */
    private static String readKey(Path filePath) throws IOException, InvalidKeySpecException {
        try {
            return Files.readString(filePath, StandardCharsets.UTF_8);
        } catch (CharacterCodingException e) {
            throw new InvalidKeySpecException("The file is damaged, or does not contain a key", e);
        }
    }

    /** Like {@link #readKey}, but with the exception that the encrypted keys give for wrong content. */
    private static String readEncryptedKey(Path filePath) throws IOException, BadCipherTextException {
        try {
            return Files.readString(filePath, StandardCharsets.UTF_8);
        } catch (CharacterCodingException e) {
            throw new BadCipherTextException("The file is damaged, or does not contain an encrypted key", e);
        }
    }

    // ========== Key Format Conversion ==========

    /**
     * Converts a private key to unencrypted PKCS#8 PEM text.
     *
     * @param privateKey the private key
     * @return the PEM text, which must be kept secret
     */
    public static String privateKeyToPem(PrivateKey privateKey) {
        byte[] encoded = encode(privateKey);
        try {
            return PemBlock.format(encoded, PRIVATE_KEY);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /**
     * Converts a private key to encrypted PKCS#8 PEM text, which OpenSSL and others can also read.
     *
     * @param privateKey the private key
     * @param password password for encryption, cannot be blank
     * @return the PEM text
     * @throws BadCipherConfigurationException if encryption fails
     */
    public static String privateKeyToPem(PrivateKey privateKey, Password password)
            throws BadCipherConfigurationException {
        byte[] encoded = encode(privateKey);
        try {
            return PemBlock.format(EncryptedPrivateKey.encrypt(encoded, password), ENCRYPTED_PRIVATE_KEY);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /**
     * Converts a public key to X.509 PEM text.
     *
     * @param publicKey the public key
     * @return the PEM text
     */
    public static String publicKeyToPem(PublicKey publicKey) {
        return PemBlock.format(publicKey.getEncoded(), PUBLIC_KEY);
    }

    /**
     * Reads a private key from unencrypted PKCS#8 PEM text, for example from a secret manager.
     *
     * @param pem the PEM text
     * @return the private key
     * @throws GeneralSecurityException if the text is not a supported, unencrypted private key
     */
    public static PrivateKey privateKeyFromPem(String pem) throws GeneralSecurityException {
        return toPrivateKey(privateKeyBytes(pem));
    }

    /**
     * Reads a private key from encrypted PKCS#8 PEM text, for example from a secret manager.
     *
     * <p>The format does not guarantee that altered data is detected. It can in some cases be loaded as a different key.</p>
     *
     * @param pem the PEM text
     * @param password password for decryption
     * @return the private key
     * @throws BadCipherTextException if the text is not an encrypted private key, or the password is wrong
     * @throws BadCipherConfigurationException if an unsupported encryption is used
     * @throws GeneralSecurityException if the key is for an unsupported algorithm
     */
    public static PrivateKey privateKeyFromPem(String pem, Password password) throws GeneralSecurityException {
        return toPrivateKey(EncryptedPrivateKey.decrypt(encryptedPrivateKeyBytes(pem), password));
    }

    /**
     * Reads a public key from X.509 PEM text.
     *
     * @param pem the PEM text
     * @return the public key
     * @throws GeneralSecurityException if the text is not a supported public key
     */
    public static PublicKey publicKeyFromPem(String pem) throws GeneralSecurityException {
        return toPublicKey(publicKeyBytes(pem));
    }

    private static byte[] privateKeyBytes(String pem) throws InvalidKeySpecException {
        try {
            return PemBlock.parse(pem).content(PRIVATE_KEY);
        } catch (IllegalArgumentException e) {
            throw new InvalidKeySpecException("Not an unencrypted private key in PEM format", e);
        }
    }

    private static byte[] encryptedPrivateKeyBytes(String pem) throws BadCipherTextException {
        try {
            return PemBlock.parse(pem).content(ENCRYPTED_PRIVATE_KEY);
        } catch (IllegalArgumentException e) {
            throw new BadCipherTextException("Not an encrypted private key in PEM format", e);
        }
    }

    private static byte[] publicKeyBytes(String pem) throws InvalidKeySpecException {
        try {
            return PemBlock.parse(pem).content(PUBLIC_KEY);
        } catch (IllegalArgumentException e) {
            throw new InvalidKeySpecException("Not a public key in PEM format", e);
        }
    }

    private static byte[] decodePublicKey(String base64Key) throws InvalidKeySpecException {
        try {
            return EncodingUtil.base64Decode(base64Key);
        } catch (IllegalArgumentException e) {
            throw new InvalidKeySpecException("Not a public key in Base64", e);
        }
    }

    /**
     * Exports a public key as Base64-encoded string (for easy sharing).
     *
     * @param publicKey the public key to export
     * @return Base64-encoded public key
     */
    public static String publicKeyToBase64(PublicKey publicKey) {
        return EncodingUtil.base64Encode(publicKey.getEncoded());
    }

    /**
     * Imports a public key from Base64-encoded string. The key says which algorithm it is for.
     *
     * @param base64Key Base64-encoded public key
     * @return PublicKey
     * @throws GeneralSecurityException if the text is not a supported public key
     */
    public static PublicKey publicKeyFromBase64(String base64Key) throws GeneralSecurityException {
        return toPublicKey(decodePublicKey(base64Key));
    }

    /**
     * Imports a public key from Base64-encoded string.
     *
     * @param base64Key Base64-encoded public key
     * @param algorithm the only algorithm to accept
     * @return PublicKey
     */
    public static PublicKey publicKeyFromBase64(String base64Key, KeyAlgorithm algorithm)
            throws GeneralSecurityException {
        return toPublicKey(decodePublicKey(base64Key), algorithm);
    }

    // ========== Key Information ==========

    /**
     * Tells which algorithm a public or private key is for, and its size. Use it to check a key from someone else before it
     * is trusted, since weak RSA keys are accepted when decrypting and verifying.
     *
     * @param key a public or private key
     * @return the algorithm and the size
     * @throws IllegalArgumentException if the key is not for a supported algorithm
     */
    public static KeyMetadata getKeyMetadata(Key key) {
        Objects.requireNonNull(key, "key cannot be null");
        if (!(key instanceof PublicKey) && !(key instanceof PrivateKey)) {
            throw new IllegalArgumentException("The key must be a public or private key");
        }
        KeyAlgorithm algorithm = algorithmOf(key)
                .orElseThrow(() ->
                        new IllegalArgumentException("The key is for an unsupported algorithm: " + key.getAlgorithm()));
        return new KeyMetadata(algorithm, keySizeOf(key, algorithm));
    }

    private static Optional<KeyAlgorithm> algorithmOf(Key key) {
        String name = key.getAlgorithm();
        if (name == null) {
            return Optional.empty();
        }
        if (key instanceof RSAKey) {
            return Optional.of(KeyAlgorithm.RSA);
        }
        if (key instanceof ECKey) {
            return Optional.of(KeyAlgorithm.EC);
        }
        if (isEd25519(key)) {
            return Optional.of(KeyAlgorithm.ED25519);
        }
        if (MlDsa87.isKey(key)) {
            return Optional.of(KeyAlgorithm.ML_DSA_87);
        }
        for (KeyAlgorithm algorithm : KeyAlgorithm.values()) {
            if (algorithm.getAlgorithmName().equalsIgnoreCase(name)) {
                return Optional.of(algorithm);
            }
        }
        return Optional.empty();
    }

    /** The JDK calls Ed25519 and Ed448 keys {@code EdDSA}, so the curve must be checked. */
    private static boolean isEd25519(Key key) {
        if ("Ed25519".equalsIgnoreCase(key.getAlgorithm())) {
            return true;
        }
        return key instanceof java.security.interfaces.EdECKey edKey
                && NamedParameterSpec.ED25519
                        .getName()
                        .equalsIgnoreCase(edKey.getParams().getName());
    }

    private static OptionalInt keySizeOf(Key key, KeyAlgorithm algorithm) {
        return switch (algorithm) {
            case RSA -> OptionalInt.of(((RSAKey) key).getModulus().bitLength());
            case EC -> OptionalInt.of(((ECKey) key).getParams().getOrder().bitLength());
            case ED25519 -> OptionalInt.of(ED25519_BITS);
            // A number of bits does not describe the strength of post-quantum keys
            case X_WING, ML_DSA_65_ED25519, ML_DSA_87 -> OptionalInt.empty();
        };
    }

    // ========== Helper Methods ==========

    /**
     * BouncyCastle includes the public key for Ed25519 (version 1, RFC 5958), which OpenSSL 3.0 cannot read. It can be
     * computed from the private key, so it is left out.
     */
    private static byte[] encode(PrivateKey privateKey) {
        byte[] encoded = copyOfEncoded(privateKey);
        if (encoded == null) {
            throw new IllegalArgumentException("The private key cannot be exported, such as one in an HSM");
        }
        PrivateKeyInfo info = PrivateKeyInfo.getInstance(encoded);
        AlgorithmIdentifier algorithm = info.getPrivateKeyAlgorithm();
        if (!info.hasPublicKey() || !ED25519_ID.equals(algorithm.getAlgorithm())) {
            return encoded;
        }
        try {
            return new PrivateKeyInfo(algorithm, info.parsePrivateKey(), info.getAttributes()).getEncoded();
        } catch (IOException e) {
            throw new IllegalArgumentException("The private key cannot be encoded", e);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /**
     * Returns a copy that can be cleared, or null if the key cannot be exported. The arrays from {@link Key#getEncoded()}
     * are cleared here, unless it returns the array inside the key. The JDK and BouncyCastle return copies, but the
     * interface does not require it, and a cleared key would be used as a key of zeros.
     */
    private static byte[] copyOfEncoded(Key key) {
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            return null;
        }
        byte[] copy = encoded.clone();
        byte[] other = key.getEncoded();
        if (other != null && other != encoded) {
            Arrays.fill(encoded, (byte) 0);
            Arrays.fill(other, (byte) 0);
        }
        return copy;
    }

    private static void writeSecret(Path filePath, String content, CopyOption... options) throws IOException {
        boolean replace = replaceExisting(options);
        byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
        try (TemporaryFile file = TemporaryFile.forOwner(targetOf(filePath), TEMPORARY_PREFIX)) {
            file.out().write(bytes);
            moveToTarget(file, replace);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /** Like {@link #writeSecret}, but with the permissions and group of the existing file, or the default ones for a new file. */
    private static void writePublic(Path filePath, String content, CopyOption... options) throws IOException {
        boolean replace = replaceExisting(options);
        try (TemporaryFile file = TemporaryFile.withDefaultPermissions(targetOf(filePath), TEMPORARY_PREFIX)) {
            file.out().write(content.getBytes(StandardCharsets.UTF_8));
            if (replace) {
                file.copyPermissionsOfTarget();
            }
            moveToTarget(file, replace);
        }
    }

    private static boolean replaceExisting(CopyOption... options) {
        boolean replace = false;
        for (CopyOption option : options) {
            if (option != StandardCopyOption.REPLACE_EXISTING) {
                throw new IllegalArgumentException("Only REPLACE_EXISTING is supported, but was: " + option);
            }
            replace = true;
        }
        return replace;
    }

    private static void moveToTarget(TemporaryFile file, boolean replace) throws IOException {
        if (replace) {
            file.replaceTarget();
        } else {
            file.moveToNewTarget();
        }
    }

    /**
     * The file that a symbolic link points to is written, and not the link itself, also if it does not exist yet.
     *
     * <p>The system can refuse to follow a link, such as one that another user has made in a shared directory. Each link
     * is therefore only followed here if the system also does it.</p>
     */
    private static Path targetOf(Path filePath) throws IOException {
        Path target = filePath.toAbsolutePath();
        for (int links = 0; Files.isSymbolicLink(target); links++) {
            if (links == MAX_LINKS) {
                throw new FileSystemLoopException(filePath.toString());
            }
            try {
                // Not Files.exists(), which hides that access is denied
                Files.readAttributes(target, BasicFileAttributes.class);
            } catch (NoSuchFileException e) {
                // The link is allowed, but the file does not exist yet
            }
            target = target.resolveSibling(Files.readSymbolicLink(target));
        }
        return target;
    }

    private static PublicKey toPublicKey(byte[] keyBytes, KeyAlgorithm algorithm) throws GeneralSecurityException {
        AlgorithmIdentifier found;
        try {
            found = SubjectPublicKeyInfo.getInstance(keyBytes).getAlgorithm();
        } catch (RuntimeException e) {
            found = null; // the KeyFactory rejects it
        }
        requireAlgorithm(found, algorithm);
        KeyFactory keyFactory = KeyFactory.getInstance(algorithm.getAlgorithmName(), PROVIDER);
        return keyFactory.generatePublic(new X509EncodedKeySpec(keyBytes));
    }

    /** Clears {@code keyBytes}. */
    private static PrivateKey toPrivateKey(byte[] keyBytes) throws GeneralSecurityException {
        try {
            AlgorithmIdentifier algorithm;
            try {
                algorithm = PrivateKeyInfo.getInstance(keyBytes).getPrivateKeyAlgorithm();
            } catch (RuntimeException e) {
                throw new InvalidKeySpecException("Not an unencrypted PKCS#8 private key", e);
            }
            return toPrivateKey(keyBytes, algorithmOf(algorithm));
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    private static PublicKey toPublicKey(byte[] keyBytes) throws GeneralSecurityException {
        AlgorithmIdentifier algorithm;
        try {
            algorithm = SubjectPublicKeyInfo.getInstance(keyBytes).getAlgorithm();
        } catch (RuntimeException e) {
            throw new InvalidKeySpecException("Not an X.509 public key", e);
        }
        return toPublicKey(keyBytes, algorithmOf(algorithm));
    }

    /**
     * Says which algorithm a key of another supported algorithm is for. The message of the provider only has the object
     * identifier. Content that cannot be read, and unsupported algorithms, are left to the provider.
     */
    private static void requireAlgorithm(AlgorithmIdentifier found, KeyAlgorithm expected)
            throws InvalidKeySpecException {
        if (found == null) {
            return;
        }
        KeyAlgorithm actual;
        try {
            actual = algorithmOf(found);
        } catch (InvalidKeySpecException e) {
            return;
        }
        if (actual != expected) {
            throw new InvalidKeySpecException("The key is " + actual + ", but " + expected + " was expected");
        }
    }

    private static KeyAlgorithm algorithmOf(AlgorithmIdentifier identifier) throws InvalidKeySpecException {
        ASN1ObjectIdentifier id = identifier.getAlgorithm();
        if (PKCSObjectIdentifiers.rsaEncryption.equals(id) || PKCSObjectIdentifiers.id_RSASSA_PSS.equals(id)) {
            return KeyAlgorithm.RSA;
        }
        if (X9ObjectIdentifiers.id_ecPublicKey.equals(id)) {
            return KeyAlgorithm.EC;
        }
        if (ED25519_ID.equals(id)) {
            return KeyAlgorithm.ED25519;
        }
        if (X_WING_ID.equals(id)) {
            return KeyAlgorithm.X_WING;
        }
        if (ML_DSA_65_ED25519_ID.equals(id)) {
            return KeyAlgorithm.ML_DSA_65_ED25519;
        }
        if (MlDsa87.ID.equals(id)) {
            return KeyAlgorithm.ML_DSA_87;
        }
        throw new InvalidKeySpecException("The key is for an unsupported algorithm: " + id);
    }

    /** The algorithm and size of a public or private key. */
    @Value
    @AllArgsConstructor(access = AccessLevel.PRIVATE)
    public static class KeyMetadata {
        /** The algorithm that the key is for. */
        KeyAlgorithm algorithm;

        /** The size in bits, which is empty for post-quantum keys. */
        OptionalInt keySize;
    }
}
