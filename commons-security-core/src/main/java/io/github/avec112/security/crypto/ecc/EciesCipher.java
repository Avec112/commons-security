package io.github.avec112.security.crypto.ecc;

import io.github.avec112.security.crypto.BouncyCastleProviderInitializer;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.BlankCipherTextException;
import io.github.avec112.security.crypto.error.BlankPlainTextException;
import io.github.avec112.security.crypto.error.MissingCipherTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.crypto.error.MissingPrivateKeyException;
import io.github.avec112.security.crypto.error.MissingPublicKeyException;
import io.github.avec112.security.crypto.validate.Validate;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Objects;
import javax.crypto.Cipher;
import org.bouncycastle.jce.interfaces.ECPrivateKey;
import org.bouncycastle.jce.interfaces.ECPublicKey;
import org.bouncycastle.jce.spec.IESParameterSpec;

/**
 * ECIES (Elliptic Curve Integrated Encryption Scheme) cipher implementation.
 *
 * <p>ECIES is a hybrid encryption scheme that combines the benefits of:</p>
 * <ul>
 *   <li><b>Asymmetric encryption</b> - Uses EC public/private keys</li>
 *   <li><b>Symmetric encryption</b> - Uses AES for actual data encryption (efficient for large data)</li>
 *   <li><b>Key derivation</b> - Derives encryption keys from ECDH shared secret</li>
 *   <li><b>Authentication</b> - Includes MAC for integrity verification</li>
 * </ul>
 *
 * <p>ECIES is the ECC equivalent of RSA-OAEP hybrid encryption, but with smaller keys and better performance.</p>
 *
 * <p><b>Advantages over RSA:</b></p>
 * <ul>
 *   <li>256-bit ECC keys provide same security as 3072-bit RSA keys</li>
 *   <li>Faster encryption and decryption</li>
 *   <li>Smaller ciphertext overhead</li>
 *   <li>Built-in integrity protection (MAC)</li>
 * </ul>
 *
 * <p><b>Example usage:</b></p>
 * <pre>{@code
 * KeyPair keyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();
 *
 * CipherText cipherText = EciesCipher.encrypt(new PlainText("Secret message"), keyPair.getPublic());
 * PlainText plainText = EciesCipher.decrypt(cipherText, keyPair.getPrivate());
 * }</pre>
 */
public class EciesCipher extends BouncyCastleProviderInitializer {

    private static final String ALGORITHM = "ECIES";

    // ECIES parameters: derivation and encoding parameters for KDF and MAC
    // These are standard parameters that work with BouncyCastle's ECIES implementation
    private static final byte[] DEFAULT_DERIVATION = new byte[0];
    private static final byte[] DEFAULT_ENCODING = new byte[0];
    private static final int MAC_KEY_SIZE = 128; // bits
    private static final int CIPHER_KEY_SIZE = 128; // bits

    private EciesCipher() {}

    /**
     * Encrypts plain text using ECIES with the recipient's public key.
     *
     * @param plainText the text to encrypt, cannot be blank
     * @param publicKey the recipient's EC public key (secp256r1, secp384r1, or secp521r1)
     * @return the encrypted data, Base64 encoded
     * @throws BadCipherConfigurationException if encryption fails, for example because the key is not an EC key
     */
    public static CipherText encrypt(PlainText plainText, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, MissingPlainTextException::new);
        Validate.nonBlank(plainText.getValue(), BlankPlainTextException::new);
        Validate.nonNull(publicKey, MissingPublicKeyException::new);

        try {
            byte[] encrypted = encrypt(plainText.getValue().getBytes(StandardCharsets.UTF_8), publicKey);
            return new CipherText(EncodingUtil.base64Encode(encrypted));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new BadCipherConfigurationException("ECIES encryption failed", e);
        }
    }

    /**
     * Decrypts ECIES cipher text using the recipient's private key.
     *
     * @param cipherText the encrypted data, Base64 encoded
     * @param privateKey the recipient's EC private key
     * @return the decrypted text
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt or the key is wrong
     */
    public static PlainText decrypt(CipherText cipherText, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, MissingCipherTextException::new);
        Validate.nonBlank(cipherText.getValue(), BlankCipherTextException::new);
        Validate.nonNull(privateKey, MissingPrivateKeyException::new);

        Cipher cipher;
        try {
            cipher = initCipher(Cipher.DECRYPT_MODE, requireEcKey(privateKey));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new BadCipherConfigurationException("ECIES cipher configuration failed", e);
        }

        try {
            byte[] decrypted = cipher.doFinal(EncodingUtil.base64Decode(cipherText.getValue()));
            return new PlainText(new String(decrypted, StandardCharsets.UTF_8));
        } catch (GeneralSecurityException | RuntimeException e) {
            // BouncyCastle throws unchecked exceptions for some kinds of malformed data
            throw new BadCipherTextException("Decryption failed due to corrupt cipher text or wrong key", e);
        }
    }

    /**
     * Encrypts a plaintext string using ECIES with the recipient's public key.
     *
     * @param plaintext the text to encrypt
     * @param publicKey the recipient's EC public key (secp256r1, secp384r1, or secp521r1)
     * @return the encrypted ciphertext bytes
     * @throws GeneralSecurityException if encryption fails
     * @throws IllegalArgumentException if plaintext is null or publicKey is null
     * @deprecated use {@link #encrypt(PlainText, PublicKey)}
     */
    @Deprecated(since = "0.10.0")
    public static byte[] encrypt(String plaintext, PublicKey publicKey) throws GeneralSecurityException {
        Objects.requireNonNull(plaintext, "plaintext cannot be null");
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        return encrypt(plaintext.getBytes(StandardCharsets.UTF_8), publicKey);
    }

    /**
     * Encrypts plaintext bytes using ECIES with the recipient's public key.
     *
     * @param plaintext the data to encrypt
     * @param publicKey the recipient's EC public key
     * @return the encrypted ciphertext bytes
     * @throws GeneralSecurityException if encryption fails
     * @throws IllegalArgumentException if plaintext or publicKey is null
     */
    public static byte[] encrypt(byte[] plaintext, PublicKey publicKey) throws GeneralSecurityException {
        Objects.requireNonNull(plaintext, "plaintext cannot be null");
        Objects.requireNonNull(publicKey, "publicKey cannot be null");

        if (!(publicKey instanceof ECPublicKey)) {
            throw new IllegalArgumentException("Public key must be an EC key");
        }

        return processCipher(Cipher.ENCRYPT_MODE, publicKey, plaintext);
    }

    /**
     * Decrypts ECIES ciphertext using the recipient's private key.
     *
     * @param ciphertext the encrypted data
     * @param privateKey the recipient's EC private key
     * @return the decrypted plaintext string
     * @throws GeneralSecurityException if decryption fails
     * @throws IllegalArgumentException if ciphertext or privateKey is null
     * @deprecated use {@link #decrypt(CipherText, PrivateKey)}
     */
    @Deprecated(since = "0.10.0")
    public static String decrypt(byte[] ciphertext, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(ciphertext, "ciphertext cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        byte[] plaintext = decryptToBytes(ciphertext, privateKey);
        return new String(plaintext, StandardCharsets.UTF_8);
    }

    /**
     * Decrypts ECIES ciphertext to plaintext bytes using the recipient's private key.
     *
     * @param ciphertext the encrypted data
     * @param privateKey the recipient's EC private key
     * @return the decrypted plaintext bytes
     * @throws GeneralSecurityException if decryption fails
     * @throws IllegalArgumentException if ciphertext or privateKey is null
     */
    public static byte[] decryptToBytes(byte[] ciphertext, PrivateKey privateKey) throws GeneralSecurityException {
        Objects.requireNonNull(ciphertext, "ciphertext cannot be null");
        Objects.requireNonNull(privateKey, "privateKey cannot be null");

        return processCipher(Cipher.DECRYPT_MODE, requireEcKey(privateKey), ciphertext);
    }

    private static PrivateKey requireEcKey(PrivateKey privateKey) {
        if (!(privateKey instanceof ECPrivateKey)) {
            throw new IllegalArgumentException("Private key must be an EC key");
        }
        return privateKey;
    }

    private static byte[] processCipher(int cipherMode, Key key, byte[] input) throws GeneralSecurityException {
        return initCipher(cipherMode, key).doFinal(input);
    }

    private static Cipher initCipher(int cipherMode, Key key) throws GeneralSecurityException {
        IESParameterSpec params =
                new IESParameterSpec(DEFAULT_DERIVATION, DEFAULT_ENCODING, MAC_KEY_SIZE, CIPHER_KEY_SIZE, null);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(cipherMode, key, params);
        return cipher;
    }
}
