package io.github.avec112.security.crypto.hybrid;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.aes.EncryptionMode;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BlankCipherTextException;
import io.github.avec112.security.crypto.error.MissingCipherTextException;
import io.github.avec112.security.crypto.error.MissingEncryptedSymmetricalKeyException;
import io.github.avec112.security.crypto.error.MissingPrivateKeyException;
import io.github.avec112.security.crypto.validate.Validate;
import java.security.PrivateKey;

/**
 * The DecryptBuilder class is used to build decryption operations in a fluent way.
 * It provides methods to set the necessary parameters for decryption and to perform the decryption operation.
 *
 * @deprecated use {@link HybridCipher#decrypt(HybridEncryptionResult, PrivateKey)}
 */
@Deprecated(since = "0.10.0")
public class DecryptBuilder {

    private AesKeySize aesKeySize = AesKeySize.BIT_256;

    private EncryptionMode encryptionMode = EncryptionMode.GCM;

    private String encryptedKey;
    private CipherText cipherText;

    private PrivateKey privateKey;

    private boolean ctrDecryptionAllowed;

    private DecryptBuilder() {}

    /**
     * Creates a builder for decryption operations.
     *
     * @return a DecryptBuilder instance
     */
    public static DecryptBuilder decryptionBuilder() {
        return new DecryptBuilder();
    }

    public DecryptBuilder key(PrivateKey privateKey) {
        Validate.nonNull(privateKey, MissingPrivateKeyException::new);
        this.privateKey = privateKey;
        return this;
    }

    public DecryptBuilder encryptedKey(String encryptedKey) {
        Validate.nonBlank(encryptedKey, MissingEncryptedSymmetricalKeyException::new);
        this.encryptedKey = encryptedKey;
        return this;
    }

    public DecryptBuilder cipherText(CipherText cipherText) {
        Validate.nonNull(cipherText, MissingCipherTextException::new);
        Validate.nonBlank(cipherText.getValue(), BlankCipherTextException::new);
        this.cipherText = cipherText;
        return this;
    }

    public PlainText build() throws Exception {
        Validate.all(
                () -> Validate.nonNull(privateKey, MissingPrivateKeyException::new),
                () -> Validate.nonBlank(encryptedKey, MissingEncryptedSymmetricalKeyException::new),
                () -> Validate.nonNull(cipherText, MissingCipherTextException::new));

        HybridCipher cipher = HybridCipher.withDefaults();
        if (ctrDecryptionAllowed) {
            cipher = cipher.allowCtrDecryption();
        }
        return cipher.decrypt(
                new HybridEncryptionResult(cipherText, encryptedKey, encryptionMode, aesKeySize), privateKey);
    }

    /**
     * Accepts data encrypted with AES-CTR, which is otherwise rejected.
     *
     * @return this builder
     * @see HybridCipher#allowCtrDecryption()
     */
    public DecryptBuilder allowCtrDecryption() {
        this.ctrDecryptionAllowed = true;
        return this;
    }

    public DecryptBuilder withMode(EncryptionMode encryptionMode) {
        Validate.nonNull(encryptionMode, "encryptionMode");
        this.encryptionMode = encryptionMode;
        return this;
    }

    public DecryptBuilder withKeySize(AesKeySize aesKeySize) {
        Validate.nonNull(aesKeySize, "aesKeySize");
        this.aesKeySize = aesKeySize;
        return this;
    }
}
