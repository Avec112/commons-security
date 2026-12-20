package io.github.avec112.security.crypto;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileSystemLoopException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.*;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import lombok.Value;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/**
 * Utility class for managing cryptographic keys, including generation,
 * storage, loading, and format conversion.
 *
 * Supports RSA, EC (ECDSA/ECIES), Ed25519, post-quantum, and symmetric AES and HMAC keys.
 *
 * Files with private keys and AES keys, encrypted or not, are only accessible to the owner. On file systems without
 * POSIX permissions, such as on Windows, the permissions are inherited from the directory.
 *
 * All files, also those with public keys, are written to a temporary file in the same directory, so the user must be able
 * to create files there. An existing file is then replaced atomically, so that the old or the new key is always in place.
 * If the file system does not support that, the key can be missing if the process stops while the file is replaced. If the
 * path is a symbolic link, the file that it points to is created or replaced.
 *
 * Windows does not replace a file that is read-only, or that another program has open. If it is open, saving waits for up
 * to a second. It then fails, and the old key is kept.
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
    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");
    private static final int MAX_LINKS = 40; // the same as Linux
    private static final long MAX_WAIT_NANOS = TimeUnit.SECONDS.toNanos(1);

    private KeyStorageUtil() {}

    // ========== Asymmetric Key Pair Storage (PEM Format) ==========

    /**
     * Saves a private key to disk in PKCS#8 PEM format (unencrypted).
     *
     * WARNING: Stores private key without password protection. Use savePrivateKeyEncrypted() for production.
     *
     * @param privateKey the private key to save
     * @param filePath path where to save the key
     */
    public static void savePrivateKey(PrivateKey privateKey, Path filePath) throws IOException {
        writeSecret(filePath, privateKeyToPem(privateKey));
    }

    /**
     * Saves a private key to disk in encrypted PKCS#8 PEM format, which OpenSSL and others can also read.
     *
     * @param privateKey the private key to save
     * @param password password for encryption, cannot be blank
     * @param filePath path where to save the key
     * @throws IOException if the file cannot be written
     * @throws BadCipherConfigurationException if encryption fails
     */
    public static void savePrivateKeyEncrypted(PrivateKey privateKey, Password password, Path filePath)
            throws IOException, BadCipherConfigurationException {
        writeSecret(filePath, privateKeyToPem(privateKey, password));
    }

    /**
     * Saves a public key to disk in X.509 PEM format.
     *
     * <p>An existing file is replaced, also if it is read-only (except on Windows). The new file gets the same POSIX permissions and group. If
     * that is not allowed, saving fails and the existing file is kept. The owner is the user who saves the key.</p>
     *
     * @param publicKey the public key to save
     * @param filePath path where to save the key
     * @throws IOException if the file cannot be written, or the group cannot be kept
     */
    public static void savePublicKey(PublicKey publicKey, Path filePath) throws IOException {
        writePublic(filePath, publicKeyToPem(publicKey));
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
        return privateKeyFromPem(Files.readString(filePath, StandardCharsets.UTF_8));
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
        return privateKeyFromPem(Files.readString(filePath, StandardCharsets.UTF_8), password);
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
        return publicKeyFromPem(Files.readString(filePath, StandardCharsets.UTF_8));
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
        String pem = Files.readString(filePath, StandardCharsets.UTF_8);
        return toPrivateKey(privateKeyBytes(pem), algorithm);
    }

    /**
     * Loads a private key from disk (encrypted PKCS#8 PEM format). Supports files from savePrivateKeyEncrypted(), and
     * from other tools that use PBES2 with PBKDF2, HMAC-SHA256 and AES-256-CBC.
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
        String pem = Files.readString(filePath, StandardCharsets.UTF_8);
        return toPrivateKey(EncryptedPrivateKey.decrypt(encryptedPrivateKeyBytes(pem), password), algorithm);
    }

    private static PrivateKey toPrivateKey(byte[] keyBytes, KeyAlgorithm algorithm) throws GeneralSecurityException {
        KeyFactory keyFactory = KeyFactory.getInstance(algorithm.getAlgorithmName(), PROVIDER);
        return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(keyBytes));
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
        String pem = Files.readString(filePath, StandardCharsets.UTF_8);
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
     * @throws IOException if the file cannot be written
     * @throws IllegalArgumentException if the key is not 128, 192 or 256 bits
     */
    public static void saveAesKey(SecretKey secretKey, Path filePath) throws IOException {
        requireAesKeyLength(secretKey);
        saveSecretKey(secretKey, filePath);
    }

    /**
     * Saves an AES key to disk with password-based encryption.
     *
     * @param secretKey the AES key to save
     * @param password password for encryption
     * @param filePath path where to save the encrypted key
     * @throws IOException if the file cannot be written
     * @throws BadCipherConfigurationException if encryption fails
     * @throws IllegalArgumentException if the key is not 128, 192 or 256 bits
     */
    public static void saveAesKeyEncrypted(SecretKey secretKey, Password password, Path filePath)
            throws IOException, BadCipherConfigurationException {
        requireAesKeyLength(secretKey);
        saveSecretKeyEncrypted(secretKey, password, filePath);
    }

    /**
     * Loads an AES key from disk (unencrypted).
     *
     * @param filePath path to the key file
     * @return loaded SecretKey
     * @throws IOException if the file cannot be read, is empty, is encrypted or is in PEM format
     */
    public static SecretKey loadAesKey(Path filePath) throws IOException {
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
     * @throws IOException if the file cannot be written
     */
    public static void saveHmacKey(SecretKey secretKey, Path filePath) throws IOException {
        saveSecretKey(secretKey, filePath);
    }

    /**
     * Saves an HMAC key to disk with password-based encryption.
     *
     * @param secretKey the HMAC key to save
     * @param password password for encryption
     * @param filePath path where to save the encrypted key
     * @throws IOException if the file cannot be written
     * @throws BadCipherConfigurationException if encryption fails
     */
    public static void saveHmacKeyEncrypted(SecretKey secretKey, Password password, Path filePath)
            throws IOException, BadCipherConfigurationException {
        saveSecretKeyEncrypted(secretKey, password, filePath);
    }

    /**
     * Loads an HMAC key from disk (unencrypted).
     *
     * @param filePath path to the key file
     * @return loaded SecretKey
     * @throws IOException if the file cannot be read, is empty, is encrypted or is in PEM format
     */
    public static SecretKey loadHmacKey(Path filePath) throws IOException {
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

    /** Loading does not check this, since 0.10.0 could save other lengths and encrypt streams with them. */
    private static void requireAesKeyLength(SecretKey secretKey) {
        int length = secretKey.getEncoded().length;
        if (length != 16 && length != 24 && length != 32) {
            throw new IllegalArgumentException("The AES key must be 128, 192 or 256 bits");
        }
    }

    private static void saveSecretKey(SecretKey secretKey, Path filePath) throws IOException {
        writeSecret(filePath, EncodingUtil.base64Encode(secretKey.getEncoded()));
    }

    private static void saveSecretKeyEncrypted(SecretKey secretKey, Password password, Path filePath)
            throws IOException, BadCipherConfigurationException {
        PlainText keyData = new PlainText(EncodingUtil.base64Encode(secretKey.getEncoded()));
        CipherText encrypted = CryptoUtil.aesEncrypt(keyData, password);
        writeSecret(filePath, encrypted.getValue());
    }

    private static SecretKey loadSecretKey(Path filePath, String algorithm) throws IOException {
        String encoded = Files.readString(filePath, StandardCharsets.UTF_8).trim();
        // Neither is valid Base64, but the message says what is wrong
        if (encoded.contains(".") || encoded.contains("-----BEGIN")) {
            throw new IOException("The file is encrypted or in PEM format, and not an unencrypted secret key");
        }
        if (encoded.isEmpty()) {
            throw new IOException("The file does not contain a key");
        }
        try {
            return new SecretKeySpec(EncodingUtil.base64Decode(encoded), algorithm);
        } catch (IllegalArgumentException e) {
            throw new IOException("The file is damaged, or does not contain a secret key", e);
        }
    }

    private static SecretKey loadSecretKeyEncrypted(Path filePath, Password password, String algorithm)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        String cipherText = Files.readString(filePath, StandardCharsets.UTF_8);
        if (cipherText.isBlank()) {
            throw new BadCipherTextException("The file does not contain a key");
        }
        PlainText decrypted = CryptoUtil.aesDecrypt(new CipherText(cipherText), password);
        try {
            return new SecretKeySpec(EncodingUtil.base64Decode(decrypted.getValue()), algorithm);
        } catch (IllegalArgumentException e) {
            throw new BadCipherTextException("The encrypted data is not a secret key", e);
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
        return toPemFormat(encode(privateKey), PRIVATE_KEY);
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
        byte[] encrypted = EncryptedPrivateKey.encrypt(encode(privateKey), password);
        return toPemFormat(encrypted, ENCRYPTED_PRIVATE_KEY);
    }

    /**
     * Converts a public key to X.509 PEM text.
     *
     * @param publicKey the public key
     * @return the PEM text
     */
    public static String publicKeyToPem(PublicKey publicKey) {
        return toPemFormat(publicKey.getEncoded(), PUBLIC_KEY);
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

    /**
     * Converts a key to PEM format.
     *
     * @param keyBytes DER-encoded key bytes
     * @param type key type label (e.g., "PRIVATE KEY", "PUBLIC KEY")
     * @return PEM-formatted string
     */
    public static String toPemFormat(byte[] keyBytes, String type) {
        String base64 = EncodingUtil.base64Encode(keyBytes);
        StringBuilder pem = new StringBuilder();
        pem.append("-----BEGIN ").append(type).append("-----\n");

        // Split into 64-character lines
        for (int i = 0; i < base64.length(); i += 64) {
            int end = Math.min(i + 64, base64.length());
            pem.append(base64, i, end).append("\n");
        }

        pem.append("-----END ").append(type).append("-----\n");
        return pem.toString();
    }

    /**
     * Extracts DER-encoded bytes from PEM format. The text must have exactly one block. Its label is not checked, and text
     * before and after the block is ignored.
     *
     * @param pem PEM-formatted key string
     * @return DER-encoded key bytes
     * @throws IllegalArgumentException if the text does not have exactly one complete block with valid Base64
     */
    public static byte[] fromPemFormat(String pem) {
        return PemBlock.parse(pem).content();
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
    public static String exportPublicKeyAsBase64(PublicKey publicKey) {
        return EncodingUtil.base64Encode(publicKey.getEncoded());
    }

    /**
     * Imports a public key from Base64-encoded string. The key says which algorithm it is for.
     *
     * @param base64Key Base64-encoded public key
     * @return PublicKey
     * @throws GeneralSecurityException if the text is not a supported public key
     */
    public static PublicKey importPublicKeyFromBase64(String base64Key) throws GeneralSecurityException {
        return toPublicKey(decodePublicKey(base64Key));
    }

    /**
     * Imports a public key from Base64-encoded string.
     *
     * @param base64Key Base64-encoded public key
     * @param algorithm the only algorithm to accept
     * @return PublicKey
     */
    public static PublicKey importPublicKeyFromBase64(String base64Key, KeyAlgorithm algorithm)
            throws GeneralSecurityException {
        return toPublicKey(decodePublicKey(base64Key), algorithm);
    }

    // ========== Key Validation ==========

    /**
     * Validates RSA key strength meets minimum requirements.
     *
     * @param keyPair the key pair to validate
     * @param minimumBits minimum key size in bits (e.g., 2048)
     * @return true if key meets requirements
     */
    public static boolean isRsaKeySufficient(KeyPair keyPair, int minimumBits) {
        if (!(keyPair.getPrivate() instanceof RSAPrivateKey)) {
            return false;
        }
        RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
        return privateKey.getModulus().bitLength() >= minimumBits;
    }

    /**
     * Gets metadata about a key pair.
     *
     * @param keyPair the key pair to inspect
     * @return KeyMetadata with algorithm, size, and type info. The size is -1 for post-quantum keys, since a number of
     *     bits does not describe their strength
     */
    public static KeyMetadata getKeyMetadata(KeyPair keyPair) {
        String algorithm = keyPair.getPrivate().getAlgorithm();
        int keySize = getKeySize(keyPair.getPrivate());
        return new KeyMetadata(algorithm, keySize, keyPair.getPrivate().getFormat());
    }

    // ========== Helper Methods ==========

    /**
     * BouncyCastle includes the public key for Ed25519 (version 1, RFC 5958), which OpenSSL 3.0 cannot read. It can be
     * computed from the private key, so it is left out.
     */
    private static byte[] encode(PrivateKey privateKey) {
        byte[] encoded = privateKey.getEncoded();
        if (encoded == null) {
            return null; // the key cannot be exported, such as one in an HSM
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
        }
    }

    /**
     * Writes to a new file that replaces any existing one. The content is then never in a file that others can read, as
     * it would be if the permissions were changed afterwards.
     */
    private static void writeSecret(Path filePath, String content) throws IOException {
        Path target = targetOf(filePath);
        Path temporary = temporaryFileFor(target);
        FileAttribute<?>[] attributes = supportsPosix(target)
                ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(OWNER_ONLY)}
                : new FileAttribute<?>[0];
        try {
            writeNewFile(temporary, content, attributes);
            replace(temporary, target);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    /** Like {@link #writeSecret}, but with the permissions and group of the existing file, or the default ones for a new file. */
    private static void writePublic(Path filePath, String content) throws IOException {
        Path target = targetOf(filePath);
        Path temporary = temporaryFileFor(target);
        try {
            writeNewFile(temporary, content);
            if (supportsPosix(target) && Files.exists(target)) {
                copyPermissions(target, temporary);
            }
            replace(temporary, target);
        } finally {
            Files.deleteIfExists(temporary);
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

    private static Path temporaryFileFor(Path target) {
        return target.resolveSibling(".key" + RandomUtil.randomHex(16) + ".tmp");
    }

    /**
     * Writes through the channel that creates the file. If the file was opened again by name, another user with access
     * to the directory could have replaced it with one that they can read.
     */
    private static void writeNewFile(Path file, String content, FileAttribute<?>... attributes) throws IOException {
        Set<OpenOption> options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        try (SeekableByteChannel channel = Files.newByteChannel(file, options, attributes)) {
            ByteBuffer buffer = StandardCharsets.UTF_8.encode(content);
            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
        }
    }

    private static void copyPermissions(Path from, Path to) throws IOException {
        PosixFileAttributes existing = Files.readAttributes(from, PosixFileAttributes.class);
        // Links are not followed, so that the permissions of another file cannot be changed
        PosixFileAttributeView view =
                Files.getFileAttributeView(to, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        // The group first, so that the permissions are never given to another group
        if (!existing.group().equals(view.readAttributes().group())) {
            view.setGroup(existing.group());
        }
        if (!existing.permissions().equals(view.readAttributes().permissions())) {
            view.setPermissions(existing.permissions());
        }
    }

    private static boolean supportsPosix(Path path) {
        return path.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    /**
     * There is always a complete file at the target, also if the process stops, when the file system supports it.
     *
     * <p>Windows denies access while another program has the file open, which is normally only for a moment. With POSIX
     * permissions, the access is denied for other reasons, and it does not help to wait.</p>
     */
    private static void replace(Path source, Path target) throws IOException {
        long start = System.nanoTime();
        while (true) {
            try {
                move(source, target);
                return;
            } catch (AccessDeniedException e) {
                if (supportsPosix(target) || System.nanoTime() - start > MAX_WAIT_NANOS) {
                    throw e;
                }
                try {
                    Thread.sleep(10);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
            }
        }
    }

    private static void move(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static PublicKey toPublicKey(byte[] keyBytes, KeyAlgorithm algorithm) throws GeneralSecurityException {
        KeyFactory keyFactory = KeyFactory.getInstance(algorithm.getAlgorithmName(), PROVIDER);
        return keyFactory.generatePublic(new X509EncodedKeySpec(keyBytes));
    }

    private static PrivateKey toPrivateKey(byte[] keyBytes) throws GeneralSecurityException {
        AlgorithmIdentifier algorithm;
        try {
            algorithm = PrivateKeyInfo.getInstance(keyBytes).getPrivateKeyAlgorithm();
        } catch (RuntimeException e) {
            throw new InvalidKeySpecException("Not an unencrypted PKCS#8 private key", e);
        }
        return toPrivateKey(keyBytes, algorithmOf(algorithm));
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
        throw new InvalidKeySpecException("The key is for an unsupported algorithm: " + id);
    }

    private static int getKeySize(PrivateKey privateKey) {
        if (privateKey instanceof RSAPrivateKey) {
            return ((RSAPrivateKey) privateKey).getModulus().bitLength();
        } else if (privateKey instanceof ECPrivateKey) {
            return ((ECPrivateKey) privateKey).getParams().getOrder().bitLength();
        } else if (KeyAlgorithm.ED25519.getAlgorithmName().equals(privateKey.getAlgorithm())) {
            return EccCurve.ED25519.getKeySize();
        }
        return -1; // Unknown
    }

    /**
     * Metadata about a cryptographic key.
     */
    @Value
    public static class KeyMetadata {
        String algorithm;
        int keySize;
        String format;
    }
}
