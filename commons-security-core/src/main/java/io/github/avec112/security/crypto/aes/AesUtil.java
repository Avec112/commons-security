package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.BouncyCastleProviderInitializer;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.random.RandomUtil;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * This class provides utility methods for AES encryption and decryption.
 * AES = Advanced Encryption Standard.
 * AES uses the same key for encryption also called symmetrical encryption.
 *
 * <p>The AES key may come from the user, so Java chooses a security provider that supports it. All the parameters are set
 * explicitly, so the result is the same with any provider.</p>
 *
 * <p>The values used here are part of the data formats. Changing them requires a new format version.</p>
 */
public class AesUtil extends BouncyCastleProviderInitializer {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_LENGTH_BYTE = 12; // recommended by NIST for GCM
    private static final int TAG_LENGTH_BIT = 128;

    /** Recommended by OWASP for PBKDF2 with HMAC-SHA256. */
    private static final int PBKDF2_ITERATIONS = 600_000;

    private AesUtil() {}

    /**
     * Encrypts data with AES-GCM and a random IV.
     *
     * @param data   The data to encrypt.
     * @param key    The AES key.
     * @param header Data that is not encrypted, but must be the same when decrypting.
     * @return IV and encrypted data.
     * @throws BadCipherConfigurationException if the cipher cannot be set up.
     */
    public static byte[] encrypt(byte[] data, SecretKey key, byte[] header) throws BadCipherConfigurationException {
        byte[] iv = getRandomNonce(IV_LENGTH_BYTE);
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BIT, iv));
            cipher.updateAAD(header);
            byte[] encrypted = cipher.doFinal(data);
            return ByteBuffer.allocate(iv.length + encrypted.length)
                    .put(iv)
                    .put(encrypted)
                    .array();
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException(e);
        }
    }

    /**
     * Decrypts data created by {@link #encrypt}.
     *
     * @param data   IV and encrypted data.
     * @param key    The AES key.
     * @param header The same header as used for encryption.
     * @return The decrypted data.
     * @throws BadCipherTextException if the data or header is altered, or the key is wrong.
     * @throws BadCipherConfigurationException if the cipher cannot be set up.
     */
    public static byte[] decrypt(byte[] data, SecretKey key, byte[] header)
            throws BadCipherConfigurationException, BadCipherTextException {
        if (data.length < IV_LENGTH_BYTE + TAG_LENGTH_BIT / Byte.SIZE) {
            throw new BadCipherTextException("The cipher text is too short");
        }
        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BIT, data, 0, IV_LENGTH_BYTE));
            cipher.updateAAD(header);
            return cipher.doFinal(data, IV_LENGTH_BYTE, data.length - IV_LENGTH_BYTE);
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            throw new BadCipherTextException("Decryption failed due to corrupt cipher text or wrong key", e);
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
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256", PROVIDER);
        // PBE = Password-based Encryption
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, keyLength);
        byte[] derived;
        try {
            derived = factory.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword(); // only the copy in the spec
        }
        SecretKey key = new SecretKeySpec(derived, "AES"); // makes its own copy
        Arrays.fill(derived, (byte) 0);
        return key;
    }
}
