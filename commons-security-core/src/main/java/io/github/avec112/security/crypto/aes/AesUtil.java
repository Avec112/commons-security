package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.BouncyCastleProviderInitializer;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import javax.crypto.*;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * This class provides utility methods for AES encryption and decryption.
 * AES = Advanced Encryption Standard.
 * AES uses the same key for encryption also called symmetrical encryption.
 */
public class AesUtil extends BouncyCastleProviderInitializer {

    private static final int SALT_LENGTH_BYTE = 16;

    private AesUtil() {}

    /**
     * Encrypts the plain text with a key derived from the password.
     *
     * @param plainText  The text to encrypt.
     * @param password   The password from which the AES key is derived.
     * @param mode       The encryption mode.
     * @param aesKeySize The size of the derived key.
     * @return IV, salt and encrypted data, Base64 encoded.
     * @throws BadCipherConfigurationException if the cipher cannot be set up.
     */
    public static CipherText encrypt(PlainText plainText, Password password, EncryptionMode mode, AesKeySize aesKeySize)
            throws BadCipherConfigurationException {
        return encrypt(plainText, password, mode, aesKeySize, new byte[0]);
    }

    /** As above, but also authenticates the header, which only works with GCM. */
    static CipherText encrypt(
            PlainText plainText, Password password, EncryptionMode mode, AesKeySize aesKeySize, byte[] header)
            throws BadCipherConfigurationException {
        byte[] iv = getRandomNonce(mode.getIvLength());
        byte[] salt = getRandomNonce(SALT_LENGTH_BYTE);
        try {
            Cipher cipher = createCipher(password, salt, iv, Cipher.ENCRYPT_MODE, mode, aesKeySize.getKeySize());
            if (header.length > 0) {
                cipher.updateAAD(header);
            }
            byte[] encrypted = cipher.doFinal(plainText.getValue().getBytes(StandardCharsets.UTF_8));
            byte[] output = ByteBuffer.allocate(iv.length + salt.length + encrypted.length)
                    .put(iv)
                    .put(salt)
                    .put(encrypted)
                    .array();
            return new CipherText(EncodingUtil.base64Encode(output));
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException(e);
        }
    }

    /**
     * Decrypts data created by {@link #encrypt}.
     *
     * @param cipherText The data to decrypt.
     * @param password   The password from which the AES key is derived.
     * @param mode       The encryption mode used for encryption.
     * @param aesKeySize The key size used for encryption.
     * @return The decrypted text.
     * @throws BadCipherTextException if the data is invalid or the password is wrong. CTR cannot detect this.
     * @throws BadCipherConfigurationException if the cipher cannot be set up.
     */
    public static PlainText decrypt(
            CipherText cipherText, Password password, EncryptionMode mode, AesKeySize aesKeySize)
            throws BadCipherConfigurationException, BadCipherTextException {
        return decrypt(cipherText, password, mode, aesKeySize, new byte[0]);
    }

    /** As above, but also authenticates the header, which only works with GCM. */
    static PlainText decrypt(
            CipherText cipherText, Password password, EncryptionMode mode, AesKeySize aesKeySize, byte[] header)
            throws BadCipherConfigurationException, BadCipherTextException {
        try {
            ByteBuffer buffer = ByteBuffer.wrap(EncodingUtil.base64Decode(cipherText.getValue()));
            byte[] iv = new byte[mode.getIvLength()];
            buffer.get(iv);
            byte[] salt = new byte[SALT_LENGTH_BYTE];
            buffer.get(salt);
            byte[] encrypted = new byte[buffer.remaining()];
            buffer.get(encrypted);

            Cipher cipher = createCipher(password, salt, iv, Cipher.DECRYPT_MODE, mode, aesKeySize.getKeySize());
            if (header.length > 0) {
                cipher.updateAAD(header);
            }
            return new PlainText(new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8));
        } catch (BufferUnderflowException e) {
            throw new BadCipherTextException("Please provide valid cipher text", e);
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            throw new BadCipherTextException("Decryption failed due to corrupt cipher text or wrong password", e);
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException(e);
        }
    }

    /**
     * Generates a random nonce of the specified number of bytes.
     *
     * @param numBytes The number of bytes for the nonce.
     * @return A byte array representing the random nonce.
     */
    public static byte[] getRandomNonce(int numBytes) {
        byte[] nonce = new byte[numBytes];
        RandomUtil.secureRandom().nextBytes(nonce);
        return nonce;
    }

    /**
     * Retrieves an AES secret key derived from a password using PBKDF2 algorithm.
     *
     * @param password The password from which the AES key is derived.
     * @param salt The salt used for key derivation.
     * @param keyLength The desired key length.
     * @return The generated AES secret key.
     */
    public static SecretKey getAESKeyFromPassword(char[] password, byte[] salt, int keyLength)
            throws NoSuchAlgorithmException, InvalidKeySpecException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        // PBE = Password-based Encryption
        KeySpec spec = new PBEKeySpec(password, salt, 65536, keyLength);
        return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
    }

    /**
     * Creates a Cipher object for encryption or decryption using the specified parameters.
     *
     * @param password          The password from which the AES key is derived.
     * @param salt              The salt used for key derivation.
     * @param iv                The initialization vector (IV) used for encryption or decryption.
     * @param mode              The mode of operation for the cipher: Cipher.ENCRYPT_MODE or Cipher.DECRYPT_MODE.
     * @param encryptionMode    The encryption mode to be used. See {@link EncryptionMode} for available modes.
     * @param keyLength         The desired length of the AES key.
     * @return The created Cipher object.
     *
     */
    public static Cipher createCipher(
            Password password, byte[] salt, byte[] iv, int mode, EncryptionMode encryptionMode, int keyLength)
            throws NoSuchAlgorithmException, NoSuchPaddingException, InvalidKeyException,
                    InvalidAlgorithmParameterException, InvalidKeySpecException {
        Key key = AesUtil.getAESKeyFromPassword(password.getValue().toCharArray(), salt, keyLength);
        Cipher cipher = Cipher.getInstance(encryptionMode.getAlgorithm());
        cipher.init(mode, key, encryptionMode.getAlgorithmParameterSpec(iv));
        return cipher;
    }
}
