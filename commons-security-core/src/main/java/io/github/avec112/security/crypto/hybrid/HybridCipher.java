package io.github.avec112.security.crypto.hybrid;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.aes.AesUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.crypto.error.MissingPrivateKeyException;
import io.github.avec112.security.crypto.error.MissingPublicKeyException;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.crypto.rsa.RsaUtil;
import io.github.avec112.security.crypto.validate.EncryptedText;
import io.github.avec112.security.crypto.validate.Validate;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.apache.commons.lang3.ArrayUtils;
import org.apache.commons.lang3.StringUtils;

/**
 * Hybrid encryption. The data is encrypted with AES-GCM and a random key. The key is encrypted with RSA-OAEP-SHA256.
 *
 * <p>The version and key size in the result are authenticated, so they cannot be altered unnoticed.</p>
 *
 * <p>The encrypted data does not show who the sender is. Sign it as well if that matters. If the private key is
 * stolen, all data that has been encrypted for it can be read.</p>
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

    private static final HybridCipher DEFAULTS = new HybridCipher(AesKeySize.BIT_256, new byte[0]);

    private final AesKeySize aesKeySize;
    private final byte[] associatedData;

    private HybridCipher(AesKeySize aesKeySize, byte[] associatedData) {
        this.aesKeySize = aesKeySize;
        this.associatedData = associatedData;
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
        return new HybridCipher(aesKeySize, associatedData);
    }

    /**
     * Returns a copy that binds the encrypted data to the given context, such as a user id. The associated data is not part
     * of the result, but decryption fails unless the same value is given.
     *
     * @param associatedData the context, or an empty array for none
     * @return a new cipher
     */
    public HybridCipher withAssociatedData(byte[] associatedData) {
        Validate.nonNull(associatedData, "associatedData");
        return new HybridCipher(aesKeySize, associatedData.clone());
    }

    /**
     * Encrypts the plain text for the owner of the public key.
     *
     * @param plainText the text to encrypt, can be empty
     * @param publicKey the RSA public key of the recipient
     * @return the encrypted data together with what is needed to decrypt it
     * @throws BadCipherConfigurationException if encryption fails, for example because the key is not an RSA key
     */
    public HybridEncryptionResult encrypt(PlainText plainText, PublicKey publicKey)
            throws BadCipherConfigurationException {
        Validate.nonNull(plainText, MissingPlainTextException::new);
        Validate.nonNull(plainText.getValue(), MissingPlainTextException::new);

        return encrypt(plainText.getValue().getBytes(StandardCharsets.UTF_8), publicKey);
    }

    /**
     * Encrypts bytes for the owner of the public key. All the data is kept in memory.
     *
     * @param data      the data to encrypt
     * @param publicKey the RSA public key of the recipient
     * @return the encrypted data together with what is needed to decrypt it
     * @throws BadCipherConfigurationException if encryption fails, for example because the key is not an RSA key
     */
    public HybridEncryptionResult encrypt(byte[] data, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(data, "data");
        Validate.nonNull(publicKey, MissingPublicKeyException::new);

        byte[] key = RandomUtil.randomBytes(aesKeySize.getKeySize() / Byte.SIZE);
        // The key is Base64 encoded also before it is encrypted. It is not necessary, but part of the format
        byte[] encodedKey = EncodingUtil.base64Encode(key).getBytes(StandardCharsets.US_ASCII);
        try {
            String encryptedKey = EncodingUtil.base64Encode(RsaUtil.encrypt(encodedKey, publicKey));
            byte[] encrypted = AesUtil.encrypt(data, new SecretKeySpec(key, "AES"), header(aesKeySize));

            return new HybridEncryptionResult(
                    new CipherText(EncodingUtil.base64Encode(encrypted)), encryptedKey, aesKeySize);
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(encodedKey, (byte) 0);
        }
    }

    /**
     * Decrypts the result of a hybrid encryption.
     *
     * @param result     the encrypted data
     * @param privateKey the RSA private key of the recipient
     * @return the decrypted text
     * @throws BadCipherTextException if the data is incomplete or altered, has an unknown version, or the key is
     *     wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     */
    public PlainText decrypt(HybridEncryptionResult result, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        return new PlainText(new String(decryptToBytes(result, privateKey), StandardCharsets.UTF_8));
    }

    /**
     * Decrypts the result of a hybrid encryption of bytes.
     *
     * @param result     the encrypted data
     * @param privateKey the RSA private key of the recipient
     * @return the decrypted data
     * @throws BadCipherTextException if the data is incomplete or altered, has an unknown version, or the key is
     *     wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     */
    public byte[] decryptToBytes(HybridEncryptionResult result, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(result, "result");
        Validate.nonNull(privateKey, MissingPrivateKeyException::new);
        requireComplete(result);
        if (!HybridEncryptionResult.VERSION.equals(result.getVersion())) {
            throw new BadCipherTextException("Unknown version of the encrypted data: " + result.getVersion());
        }

        SecretKey key = decryptKey(result, privateKey);
        byte[] data = EncryptedText.decode(result.getCipherText().getValue());
        return AesUtil.decrypt(data, key, header(result.getAesKeySize()));
    }

    private static SecretKey decryptKey(HybridEncryptionResult result, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        byte[] decrypted = RsaUtil.decrypt(EncryptedText.decode(result.getEncryptedKey()), privateKey);
        String encoded = new String(decrypted, StandardCharsets.UTF_8);
        byte[] key = StringUtils.isBlank(encoded) ? new byte[0] : EncryptedText.decode(encoded);
        if (key.length * Byte.SIZE != result.getAesKeySize().getKeySize()) {
            throw new BadCipherTextException("The encrypted key does not match the key size");
        }
        return new SecretKeySpec(key, "AES");
    }

    private byte[] header(AesKeySize keySize) {
        String header = "hybrid." + HybridEncryptionResult.VERSION + "." + keySize.getKeySize();
        return ArrayUtils.addAll(header.getBytes(StandardCharsets.US_ASCII), associatedData);
    }

    /** A result read from JSON may lack any of the fields. */
    private static void requireComplete(HybridEncryptionResult result) throws BadCipherTextException {
        if (result.getCipherText() == null
                || StringUtils.isBlank(result.getCipherText().getValue())
                || StringUtils.isBlank(result.getEncryptedKey())
                || result.getAesKeySize() == null) {
            throw new BadCipherTextException("The encrypted data is incomplete");
        }
    }
}
