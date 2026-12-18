package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.NoSuchPaddingException;
import lombok.Getter;
import org.apache.commons.lang3.Validate;

/**
 * A class that represents an AES Decryptor.
 *
 * This class provides methods to decrypt AES encrypted cipher text using a password.
 */
@Getter
public class AesDecryptor {
    private final Password password;
    private final CipherText cipherText;

    private static final int SALT_LENGTH_BYTE = 16;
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
        try {
            final byte[] bytes = decryptCipherText(cipherText, password);
            return new PlainText(new String(bytes, StandardCharsets.UTF_8));
        } catch (BufferUnderflowException e) {
            throw new BadCipherTextException("Please provide valid cipher text");
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            throw new BadCipherTextException("Decryption failed due to corrupt cipher text or wrong password", e);
        } catch (InvalidAlgorithmParameterException
                | NoSuchPaddingException
                | NoSuchAlgorithmException
                | InvalidKeySpecException
                | InvalidKeyException e) {
            throw new BadCipherConfigurationException(e);
        }
    }

    /**
     * Decrypts the given cipher text using the provided password.
     *
     * @param cipherText the cipher text to be decrypted
     * @param password   the password used for decryption
     * @return the decrypted data as a byte array
     */
    private byte[] decryptCipherText(CipherText cipherText, Password password)
            throws NoSuchAlgorithmException, InvalidKeySpecException, NoSuchPaddingException, InvalidKeyException,
                    InvalidAlgorithmParameterException, IllegalBlockSizeException, BadPaddingException {
        final String cipherTextEncoded = cipherText.getValue();
        final byte[] cipherTextBytes = EncodingUtil.base64Decode(cipherTextEncoded);

        ByteBuffer buffer = ByteBuffer.wrap(cipherTextBytes); // IV+SALT+CIPHERTEXT

        // 12 bytes GCM vs 16 bytes CTR
        int ivLengthByte = getMode().getIvLength();
        byte[] iv = new byte[ivLengthByte];
        buffer.get(iv);

        // 16 bytes salt
        byte[] salt = new byte[SALT_LENGTH_BYTE];
        buffer.get(salt);

        byte[] cText = new byte[buffer.remaining()];
        buffer.get(cText);

        Cipher cipher = AesUtil.createCipher(
                password,
                salt,
                iv,
                Cipher.DECRYPT_MODE,
                getMode(),
                getAesKeySize().getKeySize());
        return cipher.doFinal(cText);
    }
}
