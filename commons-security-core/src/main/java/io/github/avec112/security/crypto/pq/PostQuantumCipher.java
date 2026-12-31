package io.github.avec112.security.crypto.pq;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import io.github.avec112.security.internal.EncryptedText;
import io.github.avec112.security.internal.FormatVersion;
import io.github.avec112.security.internal.Utf8;
import io.github.avec112.security.internal.Validate;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;

/**
 * Encryption that also protects against quantum computers, implemented with HPKE (RFC 9180).
 *
 * <p>A new key is agreed for every message with X-Wing, and the data is encrypted with AES-256-GCM, which also detects
 * altered data. X-Wing combines ML-KEM-768 and X25519. Both have to be broken to read the data, so it is
 * still protected by ML-KEM-768 if X25519 is broken, and the other way around.</p>
 *
 * <p>The text variant has the format {@code v1.<data>}, where the data is Base64 encoded. The byte variant has the
 * version as its first byte, followed by the same data. The data is the encapsulated key (1120 bytes) and the encrypted
 * text. The version is part of the key derivation, so it cannot be altered unnoticed.</p>
 *
 * <p>The cipher accepts every type of post-quantum encryption key that the library supports. That is only X-Wing
 * ({@link io.github.avec112.security.crypto.KeyAlgorithm#X_WING}) today, but a later version can accept more. To only
 * accept one, load the key with a {@code KeyAlgorithm}, or check it with {@code KeyStorageUtil.getKeyMetadata()}. A later
 * version can also write a newer format, which older versions cannot read.</p>
 *
 * <p>The encrypted data does not show who the sender is. Sign it as well if that matters. If the private key is
 * stolen, all data that has been encrypted for it can be read. The value of the private key must be available, so it
 * cannot be stored in hardware.</p>
 *
 * <p>Instances are immutable, so they can be reused and shared between threads.</p>
 *
 * <p><b>Example usage:</b></p>
 * <pre>{@code
 * KeyPair keyPair = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
 *
 * CipherText cipherText = PostQuantumCipher.withDefaults().encrypt(new PlainText("Secret message"), keyPair.getPublic());
 * PlainText plainText = PostQuantumCipher.withDefaults().decrypt(cipherText, keyPair.getPrivate());
 * }</pre>
 */
public final class PostQuantumCipher extends BouncyCastleProviderInitializer {

    private static final byte VERSION = 1;
    private static final String TEXT_HEADER = "v" + VERSION + ".";

    // HPKE parameters. Both sides must use the same values
    private static final byte[] INFO = ("commons-security PQ v" + VERSION).getBytes(StandardCharsets.US_ASCII);

    private static final PostQuantumCipher DEFAULTS = new PostQuantumCipher(new byte[0]);

    private final byte[] associatedData;

    private PostQuantumCipher(byte[] associatedData) {
        this.associatedData = associatedData;
    }

    /**
     * Returns the cipher.
     *
     * @return the cipher
     */
    public static PostQuantumCipher withDefaults() {
        return DEFAULTS;
    }

    /**
     * Returns a copy that binds the encrypted data to the given context, such as a user id. The associated data is neither
     * encrypted nor stored, but decryption fails unless the same value is given.
     *
     * @param associatedData the context, or an empty array for none
     * @return a new cipher
     */
    public PostQuantumCipher withAssociatedData(byte[] associatedData) {
        Validate.nonNull(associatedData, "associatedData");
        return new PostQuantumCipher(associatedData.clone());
    }

    /**
     * Encrypts plain text with the recipient's public key.
     *
     * @param plainText the text to encrypt, can be empty
     * @param publicKey the recipient's post-quantum public key, such as an X-Wing key
     * @return the encrypted data
     * @throws BadCipherConfigurationException if encryption fails, for example because of the key type
     */
    public CipherText encrypt(PlainText plainText, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, "plainText");

        byte[] data = seal(Utf8.encode(plainText.getValue()), publicKey);
        return new CipherText(TEXT_HEADER + EncodingUtil.base64Encode(data));
    }

    /**
     * Decrypts cipher text with the recipient's private key.
     *
     * @param cipherText the encrypted data
     * @param privateKey the recipient's post-quantum private key, such as an X-Wing key
     * @return the decrypted text
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt, has an unknown version, or the key is wrong
     */
    public PlainText decrypt(CipherText cipherText, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, "cipherText");
        Validate.notBlankCipherText(cipherText.getValue());
        Validate.nonNull(privateKey, "privateKey");

        String value = cipherText.getValue().strip();
        if (!value.startsWith(TEXT_HEADER) || value.length() == TEXT_HEADER.length()) {
            throw FormatVersion.unknownCipherText(value, VERSION);
        }
        byte[] data = EncryptedText.decode(value.substring(TEXT_HEADER.length()));
        return new PlainText(Utf8.decrypted(open(data, privateKey)));
    }

    /**
     * Encrypts bytes with the recipient's public key.
     *
     * @param plaintext the data to encrypt
     * @param publicKey the recipient's post-quantum public key, such as an X-Wing key
     * @return the encrypted data
     * @throws BadCipherConfigurationException if encryption fails, for example because of the key type
     */
    public byte[] encrypt(byte[] plaintext, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(plaintext, "plaintext");

        byte[] data = seal(plaintext, publicKey);
        return ByteBuffer.allocate(1 + data.length).put(VERSION).put(data).array();
    }

    /**
     * Decrypts bytes with the recipient's private key.
     *
     * @param ciphertext the encrypted data
     * @param privateKey the recipient's post-quantum private key, such as an X-Wing key
     * @return the decrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt, has an unknown version, or the key is wrong
     */
    public byte[] decryptToBytes(byte[] ciphertext, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(ciphertext, "ciphertext");
        Validate.nonNull(privateKey, "privateKey");

        if (ciphertext.length == 0 || ciphertext[0] != VERSION) {
            throw FormatVersion.unknownCipherText(ciphertext, VERSION);
        }
        return open(Arrays.copyOfRange(ciphertext, 1, ciphertext.length), privateKey);
    }

    private byte[] seal(byte[] plaintext, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(publicKey, "publicKey");
        try {
            AsymmetricKeyParameter key = PublicKeyFactory.createKey(publicKey.getEncoded());
            if (!(key instanceof XWingPublicKeyParameters)) {
                throw wrongKeyType(publicKey.getAlgorithm());
            }
            byte[][] sealed = hpke().seal(key, INFO, associatedData, plaintext, null, null, null);
            byte[] encrypted = sealed[0];
            byte[] encapsulatedKey = sealed[1];
            return ByteBuffer.allocate(encapsulatedKey.length + encrypted.length)
                    .put(encapsulatedKey)
                    .put(encrypted)
                    .array();
        } catch (IOException | InvalidCipherTextException | RuntimeException e) {
            throw new BadCipherConfigurationException("Post-quantum encryption failed", e);
        }
    }

    private byte[] open(byte[] data, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        HPKE hpke = hpke();
        AsymmetricCipherKeyPair keyPair;
        try {
            AsymmetricKeyParameter key = PrivateKeyFactory.createKey(privateKey.getEncoded());
            if (!(key instanceof XWingPrivateKeyParameters)) {
                throw wrongKeyType(privateKey.getAlgorithm());
            }
            keyPair = hpke.deserializePrivateKey(hpke.serializePrivateKey(key), null);
        } catch (IOException | RuntimeException e) {
            throw new BadCipherConfigurationException("Post-quantum cipher configuration failed", e);
        }

        if (data.length < hpke.getEncSize()) {
            throw new BadCipherTextException("The cipher text is too short");
        }
        byte[] encapsulatedKey = Arrays.copyOf(data, hpke.getEncSize());
        byte[] encrypted = Arrays.copyOfRange(data, hpke.getEncSize(), data.length);
        try {
            return hpke.open(encapsulatedKey, keyPair, INFO, associatedData, encrypted, null, null, null);
        } catch (InvalidCipherTextException | RuntimeException e) {
            throw new BadCipherTextException(
                    "Decryption failed due to corrupt cipher text, wrong key or wrong associated data", e);
        }
    }

    private static IllegalArgumentException wrongKeyType(String algorithm) {
        return new IllegalArgumentException("Key must be an X-Wing key, but was: " + algorithm);
    }

    private static HPKE hpke() {
        return new HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256);
    }
}
