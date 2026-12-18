package io.github.avec112.security.crypto.hybrid;

import io.github.avec112.security.crypto.aes.AesDecryptor;
import io.github.avec112.security.crypto.aes.AesEncryptor;
import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.aes.EncryptionMode;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.BlankPlainTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.crypto.error.MissingPrivateKeyException;
import io.github.avec112.security.crypto.error.MissingPublicKeyException;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.crypto.rsa.RsaCipher;
import io.github.avec112.security.crypto.validate.Validate;
import java.security.PrivateKey;
import java.security.PublicKey;
import org.apache.commons.lang3.StringUtils;

/**
 * Hybrid encryption. The data is encrypted with AES-GCM, using a key derived from a random password. The password is
 * encrypted with RSA-OAEP-SHA256.
 *
 * <p>Instances are immutable and only hold settings, so they can be reused and shared between threads.</p>
 *
 * <pre>{@code
 * HybridCipher cipher = HybridCipher.withDefaults();
 * HybridEncryptionResult result = cipher.encrypt(new PlainText("Sensitive message"), publicKey);
 * PlainText plainText = cipher.decrypt(result, privateKey);
 * }</pre>
 */
public final class HybridCipher {

    /** 256 bits of entropy, so the password is never weaker than the strongest AES key. */
    private static final int RANDOM_PASSWORD_BYTES = 32;

    private static final HybridCipher DEFAULTS = new HybridCipher(AesKeySize.BIT_256, false);

    private final AesKeySize aesKeySize;
    private final boolean ctrDecryptionAllowed;

    private HybridCipher(AesKeySize aesKeySize, boolean ctrDecryptionAllowed) {
        this.aesKeySize = aesKeySize;
        this.ctrDecryptionAllowed = ctrDecryptionAllowed;
    }

    /**
     * Returns a cipher that encrypts with AES-GCM and a 256-bit key.
     *
     * @return the cipher
     */
    public static HybridCipher withDefaults() {
        return DEFAULTS;
    }

    /**
     * Returns a copy that encrypts with the given AES key size. Decryption always uses the key size in the result.
     *
     * @param aesKeySize the AES key size
     * @return a new cipher
     */
    public HybridCipher withKeySize(AesKeySize aesKeySize) {
        Validate.nonNull(aesKeySize, "aesKeySize");
        return new HybridCipher(aesKeySize, ctrDecryptionAllowed);
    }

    /**
     * Returns a copy that also decrypts data encrypted with AES-CTR.
     *
     * <p><b>Warning:</b> CTR does not detect altered data. The mode in a {@link HybridEncryptionResult} is not
     * protected either, so an attacker can relabel GCM data as CTR and alter it unnoticed. Only use this for existing
     * CTR data from a source you trust.</p>
     *
     * @return a new cipher
     */
    public HybridCipher allowCtrDecryption() {
        return new HybridCipher(aesKeySize, true);
    }

    /**
     * Encrypts the plain text for the owner of the public key.
     *
     * @param plainText the text to encrypt, cannot be blank
     * @param publicKey the RSA public key of the recipient
     * @return the encrypted data together with what is needed to decrypt it
     * @throws BadCipherConfigurationException if encryption fails, for example because the key is not an RSA key
     */
    public HybridEncryptionResult encrypt(PlainText plainText, PublicKey publicKey)
            throws BadCipherConfigurationException {
        return encrypt(plainText, publicKey, EncryptionMode.GCM);
    }

    /** CTR is only available through the deprecated {@link EncryptBuilder}. */
    HybridEncryptionResult encrypt(PlainText plainText, PublicKey publicKey, EncryptionMode mode)
            throws BadCipherConfigurationException {
        Validate.nonNull(publicKey, MissingPublicKeyException::new);
        Validate.nonNull(plainText, MissingPlainTextException::new);
        Validate.nonBlank(plainText.getValue(), BlankPlainTextException::new);

        String randomPassword = RandomUtil.randomString(RANDOM_PASSWORD_BYTES);
        CipherText encryptedKey = new RsaCipher().encrypt(new PlainText(randomPassword), publicKey);
        CipherText cipherText = AesEncryptor.withPasswordAndText(new Password(randomPassword), plainText)
                .withMode(mode)
                .withKeySize(aesKeySize)
                .encrypt();

        return new HybridEncryptionResult(cipherText, encryptedKey.getValue(), mode, aesKeySize);
    }

    /**
     * Decrypts the result of a hybrid encryption.
     *
     * @param result     the encrypted data
     * @param privateKey the RSA private key of the recipient
     * @return the decrypted text
     * @throws BadCipherTextException if the data is incomplete or altered, the key is wrong, or the data uses CTR
     *     without {@link #allowCtrDecryption()}
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     */
    public PlainText decrypt(HybridEncryptionResult result, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(result, "result");
        Validate.nonNull(privateKey, MissingPrivateKeyException::new);
        requireComplete(result);
        if (result.getAesEncryptionMode() != EncryptionMode.GCM && !ctrDecryptionAllowed) {
            throw new BadCipherTextException("Data encrypted with " + result.getAesEncryptionMode()
                    + " is rejected because alterations cannot be detected. Use allowCtrDecryption() to accept it.");
        }

        PlainText password = new RsaCipher().decrypt(new CipherText(result.getEncryptedKey()), privateKey);
        return AesDecryptor.withPasswordAndCipherText(new Password(password.getValue()), result.getCipherText())
                .withMode(result.getAesEncryptionMode())
                .withKeySize(result.getAesKeySize())
                .decrypt();
    }

    /** A result read from JSON may lack any of the fields. */
    private static void requireComplete(HybridEncryptionResult result) throws BadCipherTextException {
        if (result.getCipherText() == null
                || StringUtils.isBlank(result.getCipherText().getValue())
                || StringUtils.isBlank(result.getEncryptedKey())
                || result.getAesEncryptionMode() == null
                || result.getAesKeySize() == null) {
            throw new BadCipherTextException("The encrypted data is incomplete");
        }
    }
}
