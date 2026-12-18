package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.BouncyCastleProviderInitializer;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.random.RandomUtil;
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

    private AesUtil() {}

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
