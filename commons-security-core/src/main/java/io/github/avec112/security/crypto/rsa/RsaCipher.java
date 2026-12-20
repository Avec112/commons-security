package io.github.avec112.security.crypto.rsa;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.BlankCipherTextException;
import io.github.avec112.security.crypto.error.MissingCipherTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.crypto.error.MissingPrivateKeyException;
import io.github.avec112.security.crypto.error.MissingPublicKeyException;
import io.github.avec112.security.crypto.error.PlainTextTooLongException;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.EncryptedText;
import io.github.avec112.security.internal.RsaUtil;
import io.github.avec112.security.internal.Validate;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Encryption of short texts with RSA-OAEP-SHA256. Use hybrid encryption for longer ones.
 *
 * <p>The cipher text has the format {@code v1.<data>}, where the data is Base64 encoded.</p>
 *
 * <p>Instances are immutable, so they can be reused and shared between threads.</p>
 *
 * <pre>{@code
 * RsaCipher cipher = RsaCipher.withDefaults();
 * CipherText cipherText = cipher.encrypt(new PlainText("Secret text"), publicKey);
 * PlainText plainText = cipher.decrypt(cipherText, privateKey);
 * }</pre>
 */
public final class RsaCipher {

    private static final String HEADER = "v1.";

    private static final RsaCipher DEFAULTS = new RsaCipher();

    private RsaCipher() {}

    /**
     * Returns the cipher.
     *
     * @return the cipher
     */
    public static RsaCipher withDefaults() {
        return DEFAULTS;
    }

    /**
     * Encrypts the provided plain text using the given public key.
     *
     * @param plainText  the plain text to be encrypted, can be empty
     * @param publicKey  the public key used for encryption
     * @return the encrypted cipher text
     * @throws BadCipherConfigurationException if the key has the wrong type or less than 2048 bits
     * @throws PlainTextTooLongException if the text does not fit the key. Hybrid encryption has no such limit
     */
    public CipherText encrypt(PlainText plainText, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, MissingPlainTextException::new);
        Validate.nonNull(plainText.getValue(), MissingPlainTextException::new);
        Validate.nonNull(publicKey, MissingPublicKeyException::new);

        byte[] encrypted = RsaUtil.encrypt(plainText.getValue().getBytes(StandardCharsets.UTF_8), publicKey);
        return new CipherText(HEADER + EncodingUtil.base64Encode(encrypted));
    }

    /**
     * Decrypts the given cipher text using the provided private key.
     *
     * @param cipherText  the cipher text to be decrypted
     * @param privateKey  the private key to be used for decryption
     * @return the decrypted plain text
     * @throws BadCipherConfigurationException if the key has the wrong type
     * @throws BadCipherTextException if the data is corrupt, has an unknown version, or the key is wrong
     */
    public PlainText decrypt(CipherText cipherText, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, MissingCipherTextException::new);
        Validate.nonBlank(cipherText.getValue(), BlankCipherTextException::new);
        Validate.nonNull(privateKey, MissingPrivateKeyException::new);

        String value = cipherText.getValue().strip();
        if (!value.startsWith(HEADER) || value.length() == HEADER.length()) {
            throw new BadCipherTextException("Unknown cipher text format");
        }
        byte[] decrypted = RsaUtil.decrypt(EncryptedText.decode(value.substring(HEADER.length())), privateKey);
        return new PlainText(new String(decrypted, StandardCharsets.UTF_8));
    }
}
