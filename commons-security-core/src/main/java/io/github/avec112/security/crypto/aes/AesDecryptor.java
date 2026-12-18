package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import lombok.Getter;
import org.apache.commons.lang3.Validate;

/**
 * A class that represents an AES Decryptor.
 *
 * This class provides methods to decrypt AES encrypted cipher text using a password.
 *
 * <p>Use {@link AesCipher} unless the data is encrypted with CTR. CTR data from versions before 0.10.0 does not tell
 * which mode was used, so the mode and key size must be given here.</p>
 */
@Getter
public class AesDecryptor {
    private final Password password;
    private final CipherText cipherText;

    private EncryptionMode mode = EncryptionMode.GCM;
    private AesKeySize aesKeySize = AesKeySize.BIT_256;

    private AesDecryptor(Password password, CipherText cipherText) {
        this.password = password;
        this.cipherText = cipherText;
    }

    /**
     * Creates an instance of AesDecryptor with the provided password and cipher text.
     *
     * @param password   the password used for decryption
     * @param cipherText the cipher text to be decrypted
     * @return an AesDecryptor instance
     */
    public static AesDecryptor withPasswordAndCipherText(Password password, CipherText cipherText) {
        Validate.notNull(password, "Password cannot be null");
        Validate.notNull(cipherText, "CipherText cannot be null");
        Validate.notBlank(password.getValue(), "Password cannot be blank");
        Validate.notBlank(cipherText.getValue(), "CipherText cannot be blank");

        return new AesDecryptor(password, cipherText);
    }

    /**
     * Sets the encryption mode for the AesDecryptor instance.
     *
     * @param mode the encryption mode to be set
     * @return the updated AesDecryptor instance
     */
    public AesDecryptor withMode(EncryptionMode mode) {
        Validate.notNull(mode, "Mode cannot be null");
        this.mode = mode;
        return this;
    }

    /**
     * Sets the encryption keySize for the AesDecryptor instance.
     *
     * @param aesKeySize the encryption keySize to be set
     * @return the updated AesDecryptor instance
     */
    public AesDecryptor withKeySize(AesKeySize aesKeySize) {
        Validate.notNull(aesKeySize, "aesKeySize cannot be null");
        this.aesKeySize = aesKeySize;
        return this;
    }

    /**
     * Decrypts the cipher text using the provided password.
     *
     * @return the decrypted plain text
     * @throws BadCipherConfigurationException if there is a problem with the cipher configuration
     * @throws BadCipherTextException          if the cipher text is invalid or the password is wrong. CTR cannot detect this
     */
    public PlainText decrypt() throws BadCipherConfigurationException, BadCipherTextException {
        if (AesCipher.hasHeader(cipherText)) {
            return AesCipher.withDefaults().decrypt(cipherText, password);
        }
        return AesUtil.decrypt(cipherText, password, mode, aesKeySize);
    }
}
