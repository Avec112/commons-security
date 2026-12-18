package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.BlankCipherTextException;
import io.github.avec112.security.crypto.error.BlankPlainTextException;
import io.github.avec112.security.crypto.error.MissingCipherTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.crypto.validate.Validate;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.SecretKey;

/**
 * Password-based encryption with AES-GCM. The key is derived from the password with PBKDF2.
 *
 * <p>The cipher text has the format {@code v1.<key size>.<data>}, where the data is the Base64 encoded salt, IV and
 * encrypted text. The header is authenticated, so it cannot be altered unnoticed. Version 1 means AES-GCM and PBKDF2
 * with HMAC-SHA256 and 600,000 iterations. The byte variant has the same data, after one byte with the version and one
 * with the key size in bytes.</p>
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

    private static final AesCipher DEFAULTS = new AesCipher(AesKeySize.BIT_256);

    private final AesKeySize aesKeySize;

    private AesCipher(AesKeySize aesKeySize) {
        this.aesKeySize = aesKeySize;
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
     * Returns a copy that encrypts with the given key size. Decryption uses the key size in the cipher text.
     *
     * @param aesKeySize the AES key size
     * @return a new cipher
     */
    public AesCipher withKeySize(AesKeySize aesKeySize) {
        Validate.nonNull(aesKeySize, "aesKeySize");
        return new AesCipher(aesKeySize);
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

    private byte[] seal(byte[] data, Password password) throws BadCipherConfigurationException {
        byte[] salt = AesUtil.getRandomNonce(SALT_LENGTH_BYTE);
        byte[] encrypted = AesUtil.encrypt(data, deriveKey(password, salt, aesKeySize), authenticated(aesKeySize));
        return ByteBuffer.allocate(salt.length + encrypted.length)
                .put(salt)
                .put(encrypted)
                .array();
    }

    private static byte[] open(byte[] data, Password password, AesKeySize keySize)
            throws BadCipherConfigurationException, BadCipherTextException {
        if (data.length < SALT_LENGTH_BYTE) {
            throw new BadCipherTextException("The cipher text is too short");
        }
        byte[] salt = Arrays.copyOf(data, SALT_LENGTH_BYTE);
        byte[] encrypted = Arrays.copyOfRange(data, SALT_LENGTH_BYTE, data.length);
        return AesUtil.decrypt(encrypted, deriveKey(password, salt, keySize), authenticated(keySize));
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

    /** The text header is authenticated for both variants, since it holds the same values as the byte header. */
    private static byte[] authenticated(AesKeySize keySize) {
        return textHeader(keySize).getBytes(StandardCharsets.US_ASCII);
    }

    private static byte keySizeInBytes(AesKeySize keySize) {
        return (byte) (keySize.getKeySize() / Byte.SIZE);
    }

    private static void requirePassword(Password password) {
        Validate.nonNull(password, "password");
        Validate.nonBlank(password.getValue(), () -> new IllegalArgumentException("Password cannot be blank"));
    }
}
