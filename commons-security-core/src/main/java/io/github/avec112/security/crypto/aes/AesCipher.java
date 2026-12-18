package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.BlankCipherTextException;
import io.github.avec112.security.crypto.error.BlankPlainTextException;
import io.github.avec112.security.crypto.error.MissingCipherTextException;
import io.github.avec112.security.crypto.error.MissingKeyException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.crypto.validate.Validate;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.util.Arrays;
import javax.crypto.SecretKey;
import org.apache.commons.lang3.ArrayUtils;

/**
 * Encryption with AES-GCM and either a password or an AES key. With a password, the key is derived with PBKDF2.
 *
 * <p>With a password, the cipher text has the format {@code v1.<key size>.<data>}, where the data is the Base64 encoded salt, IV and
 * encrypted text. The header is authenticated, so it cannot be altered unnoticed. Version 1 means AES-GCM and PBKDF2
 * with HMAC-SHA256 and 600,000 iterations. The byte variant has the same data, after one byte with the version and one
 * with the key size in bytes.</p>
 *
 * <p>With an AES key, the format is {@code v1.key.<data>}, where the data is the IV and encrypted text. In the byte
 * variant, the key size is 0.</p>
 *
 * <p>Instances are immutable and only hold settings, so they can be reused and shared between threads.</p>
 *
 * <pre>{@code
 * AesCipher cipher = AesCipher.withDefaults();
 * CipherText cipherText = cipher.encrypt(new PlainText("Secret text"), password);
 * PlainText plainText = cipher.decrypt(cipherText, password);
 * }</pre>
 */
public final class AesCipher {

    private static final byte VERSION = 1;
    private static final int BYTES_HEADER_LENGTH = 2; // version and key size
    private static final int SALT_LENGTH_BYTE = 16;

    // Used instead of the key size when the key is given
    private static final String KEY_TEXT_HEADER = "v" + VERSION + ".key.";
    private static final byte KEY_MARKER = 0;

    private static final AesCipher DEFAULTS = new AesCipher(AesKeySize.BIT_256, new byte[0]);

    private final AesKeySize aesKeySize;
    private final byte[] associatedData;

    private AesCipher(AesKeySize aesKeySize, byte[] associatedData) {
        this.aesKeySize = aesKeySize;
        this.associatedData = associatedData;
    }

    /**
     * Returns a cipher that uses a 256-bit key.
     *
     * @return the cipher
     */
    public static AesCipher withDefaults() {
        return DEFAULTS;
    }

    /**
     * Returns a copy that encrypts with the given key size, when used with a password. Decryption uses the key size in the
     * cipher text. An AES key has its own size.
     *
     * @param aesKeySize the AES key size
     * @return a new cipher
     */
    public AesCipher withKeySize(AesKeySize aesKeySize) {
        Validate.nonNull(aesKeySize, "aesKeySize");
        return new AesCipher(aesKeySize, associatedData);
    }

    /**
     * Returns a copy that binds the encrypted data to the given context, such as a user id. The associated data is neither
     * encrypted nor stored, but decryption fails unless the same value is given.
     *
     * @param associatedData the context, or an empty array for none
     * @return a new cipher
     */
    public AesCipher withAssociatedData(byte[] associatedData) {
        Validate.nonNull(associatedData, "associatedData");
        return new AesCipher(aesKeySize, associatedData.clone());
    }

    /**
     * Encrypts the plain text.
     *
     * @param plainText the text to encrypt, cannot be blank
     * @param password  the password the key is derived from, cannot be blank
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public CipherText encrypt(PlainText plainText, Password password) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, MissingPlainTextException::new);
        Validate.nonBlank(plainText.getValue(), BlankPlainTextException::new);
        requirePassword(password);

        byte[] data = seal(plainText.getValue().getBytes(StandardCharsets.UTF_8), password);
        return new CipherText(textHeader(aesKeySize) + EncodingUtil.base64Encode(data));
    }

    /**
     * Decrypts the cipher text.
     *
     * @param cipherText the encrypted data
     * @param password   the password used for encryption
     * @return the decrypted text
     * @throws BadCipherTextException if the data is corrupt or altered, or the password is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public PlainText decrypt(CipherText cipherText, Password password)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, MissingCipherTextException::new);
        Validate.nonBlank(cipherText.getValue(), BlankCipherTextException::new);
        requirePassword(password);

        String value = cipherText.getValue().strip();
        for (AesKeySize keySize : AesKeySize.values()) {
            String header = textHeader(keySize);
            if (value.startsWith(header) && value.length() > header.length()) {
                byte[] data = EncodingUtil.base64Decode(value.substring(header.length()));
                return new PlainText(new String(open(data, password, keySize), StandardCharsets.UTF_8));
            }
        }
        throw new BadCipherTextException("Unknown cipher text format");
    }

    /**
     * Encrypts bytes. All the data is kept in memory.
     *
     * @param data     the data to encrypt
     * @param password the password the key is derived from, cannot be blank
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public byte[] encrypt(byte[] data, Password password) throws BadCipherConfigurationException {
        Validate.nonNull(data, "data");
        requirePassword(password);

        byte[] encrypted = seal(data, password);
        return ByteBuffer.allocate(BYTES_HEADER_LENGTH + encrypted.length)
                .put(VERSION)
                .put(keySizeInBytes(aesKeySize))
                .put(encrypted)
                .array();
    }

    /**
     * Decrypts bytes created by {@link #encrypt(byte[], Password)}.
     *
     * @param data     the encrypted data
     * @param password the password used for encryption
     * @return the decrypted data
     * @throws BadCipherTextException if the data is corrupt or altered, or the password is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public byte[] decryptToBytes(byte[] data, Password password)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(data, "data");
        requirePassword(password);

        if (data.length >= BYTES_HEADER_LENGTH && data[0] == VERSION) {
            for (AesKeySize keySize : AesKeySize.values()) {
                if (data[1] == keySizeInBytes(keySize)) {
                    return open(Arrays.copyOfRange(data, BYTES_HEADER_LENGTH, data.length), password, keySize);
                }
            }
        }
        throw new BadCipherTextException("Unknown cipher text format");
    }

    /**
     * Encrypts the plain text with an AES key. The IV is random, so the same key should not be used for more than about
     * four billion (2^32) encryptions.
     *
     * @param plainText the text to encrypt, cannot be blank
     * @param key       the AES key
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public CipherText encrypt(PlainText plainText, SecretKey key) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, MissingPlainTextException::new);
        Validate.nonBlank(plainText.getValue(), BlankPlainTextException::new);
        requireAesKey(key);

        byte[] data = plainText.getValue().getBytes(StandardCharsets.UTF_8);
        return new CipherText(KEY_TEXT_HEADER
                + EncodingUtil.base64Encode(AesUtil.encrypt(data, key, authenticated(KEY_TEXT_HEADER))));
    }

    /**
     * Decrypts cipher text created by {@link #encrypt(PlainText, SecretKey)}.
     *
     * @param cipherText the encrypted data
     * @param key        the AES key used for encryption
     * @return the decrypted text
     * @throws BadCipherTextException if the data is corrupt, altered or encrypted with a password, or the key is wrong
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public PlainText decrypt(CipherText cipherText, SecretKey key)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, MissingCipherTextException::new);
        Validate.nonBlank(cipherText.getValue(), BlankCipherTextException::new);
        requireAesKey(key);

        String value = cipherText.getValue().strip();
        if (!value.startsWith(KEY_TEXT_HEADER) || value.length() == KEY_TEXT_HEADER.length()) {
            throw new BadCipherTextException("Unknown cipher text format");
        }
        byte[] data = EncodingUtil.base64Decode(value.substring(KEY_TEXT_HEADER.length()));
        return new PlainText(
                new String(AesUtil.decrypt(data, key, authenticated(KEY_TEXT_HEADER)), StandardCharsets.UTF_8));
    }

    /**
     * Encrypts bytes with an AES key. All the data is kept in memory. The same key should not be used for more than about
     * four billion (2^32) encryptions.
     *
     * @param data the data to encrypt
     * @param key  the AES key
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public byte[] encrypt(byte[] data, SecretKey key) throws BadCipherConfigurationException {
        Validate.nonNull(data, "data");
        requireAesKey(key);

        byte[] encrypted = AesUtil.encrypt(data, key, authenticated(KEY_TEXT_HEADER));
        return ByteBuffer.allocate(BYTES_HEADER_LENGTH + encrypted.length)
                .put(VERSION)
                .put(KEY_MARKER)
                .put(encrypted)
                .array();
    }

    /**
     * Decrypts bytes created by {@link #encrypt(byte[], SecretKey)}.
     *
     * @param data the encrypted data
     * @param key  the AES key used for encryption
     * @return the decrypted data
     * @throws BadCipherTextException if the data is corrupt, altered or encrypted with a password, or the key is wrong
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public byte[] decryptToBytes(byte[] data, SecretKey key)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(data, "data");
        requireAesKey(key);

        if (data.length < BYTES_HEADER_LENGTH || data[0] != VERSION || data[1] != KEY_MARKER) {
            throw new BadCipherTextException("Unknown cipher text format");
        }
        byte[] encrypted = Arrays.copyOfRange(data, BYTES_HEADER_LENGTH, data.length);
        return AesUtil.decrypt(encrypted, key, authenticated(KEY_TEXT_HEADER));
    }

    private byte[] seal(byte[] data, Password password) throws BadCipherConfigurationException {
        byte[] salt = AesUtil.getRandomNonce(SALT_LENGTH_BYTE);
        byte[] encrypted =
                AesUtil.encrypt(data, deriveKey(password, salt, aesKeySize), authenticated(textHeader(aesKeySize)));
        return ByteBuffer.allocate(salt.length + encrypted.length)
                .put(salt)
                .put(encrypted)
                .array();
    }

    private byte[] open(byte[] data, Password password, AesKeySize keySize)
            throws BadCipherConfigurationException, BadCipherTextException {
        if (data.length < SALT_LENGTH_BYTE) {
            throw new BadCipherTextException("The cipher text is too short");
        }
        byte[] salt = Arrays.copyOf(data, SALT_LENGTH_BYTE);
        byte[] encrypted = Arrays.copyOfRange(data, SALT_LENGTH_BYTE, data.length);
        return AesUtil.decrypt(encrypted, deriveKey(password, salt, keySize), authenticated(textHeader(keySize)));
    }

    private static SecretKey deriveKey(Password password, byte[] salt, AesKeySize keySize)
            throws BadCipherConfigurationException {
        try {
            return AesUtil.getAESKeyFromPassword(password.getValue().toCharArray(), salt, keySize.getKeySize());
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException(e);
        }
    }

    private static String textHeader(AesKeySize keySize) {
        return "v" + VERSION + "." + keySize.getKeySize() + ".";
    }

    /**
     * The text header is authenticated for both variants, since it holds the same values as the byte header. No header is
     * the start of another one, so it cannot be confused with the associated data that follows.
     */
    private byte[] authenticated(String textHeader) {
        return ArrayUtils.addAll(textHeader.getBytes(StandardCharsets.US_ASCII), associatedData);
    }

    private static byte keySizeInBytes(AesKeySize keySize) {
        return (byte) (keySize.getKeySize() / Byte.SIZE);
    }

    private static void requirePassword(Password password) {
        Validate.nonNull(password, "password");
        Validate.nonBlank(password.getValue(), () -> new IllegalArgumentException("Password cannot be blank"));
    }

    private static void requireAesKey(SecretKey key) throws BadCipherConfigurationException {
        Validate.nonNull(key, MissingKeyException::new);
        if (!"AES".equals(key.getAlgorithm())) {
            throw new BadCipherConfigurationException(
                    new InvalidKeyException("The key must be an AES key, but was: " + key.getAlgorithm()));
        }
    }
}
