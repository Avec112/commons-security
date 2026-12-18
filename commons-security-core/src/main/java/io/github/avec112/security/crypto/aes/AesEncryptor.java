package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import lombok.Getter;
import org.apache.commons.lang3.Validate;

/**
 * A class that provides AES encryption functionality.
 *
 * @deprecated use {@link AesCipher}, which this class delegates to
 */
@Deprecated(since = "0.10.0")
@Getter
public class AesEncryptor {

    private final Password password;
    private final PlainText plainText;
    private EncryptionMode mode = EncryptionMode.GCM; // default value
    private AesKeySize aesKeySize = AesKeySize.BIT_256; // default value

    private AesEncryptor(Password password, PlainText plainText) {
        this.password = password;
        this.plainText = plainText;
    }

    /**
     * Creates a new instance of AesEncryptor with the given password and plain text.
     *
     * @param password The password for encryption. Cannot be null or blank.
     * @param plainText The plain text to be encrypted. Cannot be null or blank.
     * @return A new instance of AesEncryptor.
     * @throws IllegalArgumentException if either password or plainText is null or blank.
     */
    public static AesEncryptor withPasswordAndText(Password password, PlainText plainText) {
        Validate.notNull(password, "Password cannot be null");
        Validate.notNull(plainText, "PlainText cannot be null");
        Validate.notBlank(password.getValue(), "Password cannot be blank");
        Validate.notBlank(plainText.getValue(), "PlainText cannot be blank");

        return new AesEncryptor(password, plainText);
    }

    /**
     * Sets the encryption mode for the AES encryptor.
     *
     * @param mode The encryption mode. Only GCM is supported.
     * @return The AES encryptor instance.
     * @throws IllegalArgumentException if mode is not GCM.
     */
    public AesEncryptor withMode(EncryptionMode mode) {
        Validate.notNull(mode, "Encryption mode cannot be null");
        Validate.isTrue(mode == EncryptionMode.GCM, "Encryption with %s is no longer supported", mode);
        this.mode = mode;

        return this; // for chaining
    }

    /**
     * Sets the encryption keySize for the AES encryptor.
     *
     * @param aesKeySize The encryption keySize to set. Cannot be null.
     * @return The AES encryptor instance for method chaining.
     * @throws IllegalArgumentException if the aesKeySize is null.
     */
    public AesEncryptor withKeySize(AesKeySize aesKeySize) {
        Validate.notNull(aesKeySize, "Encryption aesKeySize cannot be null");
        this.aesKeySize = aesKeySize;

        return this; // for chaining
    }

    /**
     * Encrypts the plain text using AES encryption.
     *
     * @return The cipher text.
     * @throws BadCipherConfigurationException if there is an error in the cipher configuration.
     */
    public CipherText encrypt() throws BadCipherConfigurationException {
        return AesCipher.withDefaults().withKeySize(aesKeySize).encrypt(plainText, password);
    }
}
