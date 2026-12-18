package io.github.avec112.security.crypto.rsa;

import io.github.avec112.security.crypto.BouncyCastleProviderInitializer;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.PlainTextTooLongException;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.crypto.validate.Validate;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import org.apache.commons.lang3.exception.ExceptionUtils;
import org.bouncycastle.crypto.DataLengthException;

/**
 * RSA-OAEP of bytes, without any format around it. Internal helper for {@link RsaCipher} and hybrid encryption.
 *
 * <p>Java chooses a security provider that supports the key, so the padding parameters are always set explicitly. They
 * are part of the data formats. Changing them requires a new format version.</p>
 */
public final class RsaUtil extends BouncyCastleProviderInitializer {

    private static final String TRANSFORMATION = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    private static final int OAEP_OVERHEAD_BYTE = 2 * 32 + 2; // two SHA-256 digests and two bytes

    // Must be explicit, since the providers have different defaults. BouncyCastle uses SHA-256 in MGF1, the JDK SHA-1
    private static final OAEPParameterSpec OAEP_PARAMETERS =
            new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    private RsaUtil() {}

    /**
     * Encrypts the data.
     *
     * @param data      the data to encrypt
     * @param publicKey the RSA public key, with at least 2048 bits
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key has the wrong type or is too weak
     * @throws PlainTextTooLongException if the data does not fit the key
     */
    public static byte[] encrypt(byte[] data, PublicKey publicKey) throws BadCipherConfigurationException {
        try {
            Validate.strongKey(publicKey);
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException(e.getMessage(), e);
        }
        requireFits(data, publicKey);
        try {
            return process(Cipher.ENCRYPT_MODE, publicKey, data);
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new BadCipherConfigurationException(ExceptionUtils.getRootCauseMessage(e), e);
        }
    }

    /**
     * Decrypts the data.
     *
     * @param data       the encrypted data
     * @param privateKey the RSA private key
     * @return the decrypted data
     * @throws BadCipherConfigurationException if the key has the wrong type
     * @throws BadCipherTextException if the data is corrupt or the key is wrong
     */
    public static byte[] decrypt(byte[] data, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        try {
            return process(Cipher.DECRYPT_MODE, privateKey, data);
        } catch (BadPaddingException
                | IllegalBlockSizeException
                | DataLengthException
                | ArrayIndexOutOfBoundsException e) {
            // Typical symptom of corrupt ciphertext or wrong key. BouncyCastle throws the two unchecked exceptions
            // when the cipher text is too large for the key
            throw new BadCipherTextException("Decryption failed due to corrupt cipher text or wrong key");
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException("RSA cipher configuration failed", e);
        }
    }

    private static void requireFits(byte[] data, PublicKey publicKey) {
        if (publicKey instanceof RSAKey) {
            int keyLength = (((RSAKey) publicKey).getModulus().bitLength() + 7) / Byte.SIZE;
            int limit = keyLength - OAEP_OVERHEAD_BYTE;
            if (data.length > limit) {
                throw new PlainTextTooLongException("RSA can encrypt at most " + limit
                        + " bytes with this key, but the text has " + data.length + ". Use hybrid encryption instead");
            }
        }
    }

    private static byte[] process(int mode, Key key, byte[] data) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(mode, key, OAEP_PARAMETERS, RandomUtil.secureRandom());
        return cipher.doFinal(data);
    }
}
