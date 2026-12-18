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
import java.nio.charset.StandardCharsets;

/**
 * Password-based encryption with AES-GCM. The key is derived from the password with PBKDF2.
 *
 * <p>The cipher text has the format {@code v1.<key size>.<data>}, where the data is the Base64 encoded IV, salt and
 * encrypted text. The header is authenticated, so it cannot be altered unnoticed. Version 1 always means AES-GCM. Data
 * from versions before 0.10.0 has no header and can still be decrypted.</p>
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

    private static final String VERSION = "v1";

    /** Not part of the Base64 alphabet, so it tells data with a header from data without. */
    private static final String SEPARATOR = ".";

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
     * Returns a copy that encrypts with the given key size. Decryption uses the key size in the cipher text. Only data
     * without a header, from versions before 0.10.0, is decrypted with the key size given here.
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

        String header = header(aesKeySize);
        CipherText data = AesUtil.encrypt(plainText, password, EncryptionMode.GCM, aesKeySize, toBytes(header));
        return new CipherText(header + data.getValue());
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

        if (!hasHeader(cipherText)) {
            return AesUtil.decrypt(cipherText, password, EncryptionMode.GCM, aesKeySize);
        }

        String value = cipherText.getValue().strip();
        for (AesKeySize keySize : AesKeySize.values()) {
            String header = header(keySize);
            if (value.startsWith(header) && value.length() > header.length()) {
                CipherText data = new CipherText(value.substring(header.length()));
                return AesUtil.decrypt(data, password, EncryptionMode.GCM, keySize, toBytes(header));
            }
        }
        throw new BadCipherTextException("Unknown cipher text format");
    }

    static boolean hasHeader(CipherText cipherText) {
        return cipherText.getValue().contains(SEPARATOR);
    }

    private static String header(AesKeySize keySize) {
        return VERSION + SEPARATOR + keySize.getKeySize() + SEPARATOR;
    }

    private static byte[] toBytes(String header) {
        return header.getBytes(StandardCharsets.US_ASCII);
    }

    private static void requirePassword(Password password) {
        Validate.nonNull(password, "password");
        Validate.nonBlank(password.getValue(), () -> new IllegalArgumentException("Password cannot be blank"));
    }
}
