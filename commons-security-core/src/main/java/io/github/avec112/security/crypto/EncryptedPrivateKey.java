package io.github.avec112.security.crypto;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import io.github.avec112.security.internal.Utf8;
import io.github.avec112.security.internal.Validate;
import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.EncryptionScheme;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

/**
 * Encrypted PKCS#8 private keys (PBES2), the standard format that OpenSSL and others also use. The key is derived with
 * PBKDF2 and HMAC-SHA256, and the data is encrypted with AES-256-CBC. The salt and iteration count are stored with the
 * data, so the count can be increased without making existing files unreadable.
 */
final class EncryptedPrivateKey extends BouncyCastleProviderInitializer {

    /** Recommended by OWASP for PBKDF2 with HMAC-SHA256. */
    private static final int ITERATIONS = 600_000;

    /** The count is read from the file. Without a limit, a manipulated file could keep the CPU busy for hours. */
    private static final BigInteger MAX_ITERATIONS = BigInteger.valueOf(10_000_000);

    private static final int SALT_LENGTH_BYTE = 16;
    private static final int IV_LENGTH_BYTE = 16;
    private static final int KEY_LENGTH_BIT = 256;

    private EncryptedPrivateKey() {}

    static byte[] encrypt(byte[] privateKey, Password password) throws BadCipherConfigurationException {
        requirePassword(password);
        byte[] salt = RandomUtil.randomBytes(SALT_LENGTH_BYTE);
        byte[] iv = RandomUtil.randomBytes(IV_LENGTH_BYTE);
        try {
            byte[] encrypted =
                    cipher(Cipher.ENCRYPT_MODE, password, salt, ITERATIONS, iv).doFinal(privateKey);

            PBKDF2Params kdf = new PBKDF2Params(
                    salt,
                    ITERATIONS,
                    KEY_LENGTH_BIT / Byte.SIZE,
                    new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE));
            PBES2Parameters parameters = new PBES2Parameters(
                    new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2, kdf),
                    new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CBC, new DEROctetString(iv)));
            return new EncryptedPrivateKeyInfo(
                            new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, parameters), encrypted)
                    .getEncoded();
        } catch (GeneralSecurityException | IOException e) {
            throw new BadCipherConfigurationException(e);
        }
    }

    /** Returns the PKCS#8 encoding, which the caller must clear. */
    static byte[] decrypt(byte[] encoded, Password password)
            throws BadCipherConfigurationException, BadCipherTextException {
        requirePassword(password);
        EncryptedPrivateKeyInfo info;
        try {
            info = EncryptedPrivateKeyInfo.getInstance(encoded);
        } catch (RuntimeException e) {
            throw new BadCipherTextException("Not an encrypted private key", e);
        }
        Cipher cipher = cipher(info.getEncryptionAlgorithm(), password);

        byte[] decrypted = null;
        try {
            decrypted = cipher.doFinal(info.getEncryptedData());
            // CBC does not detect every wrong password, but the result is then not a private key
            PrivateKeyInfo.getInstance(decrypted);
            return decrypted;
        } catch (BadPaddingException | IllegalBlockSizeException | RuntimeException e) {
            if (decrypted != null) {
                Arrays.fill(decrypted, (byte) 0);
            }
            throw new BadCipherTextException("Decryption failed due to corrupt data or wrong password", e);
        }
    }

    private static Cipher cipher(AlgorithmIdentifier algorithm, Password password)
            throws BadCipherConfigurationException {
        try {
            require(PKCSObjectIdentifiers.id_PBES2.equals(algorithm.getAlgorithm()));
            PBES2Parameters parameters = PBES2Parameters.getInstance(algorithm.getParameters());
            KeyDerivationFunc function = parameters.getKeyDerivationFunc();
            EncryptionScheme scheme = parameters.getEncryptionScheme();
            require(PKCSObjectIdentifiers.id_PBKDF2.equals(function.getAlgorithm()));
            require(NISTObjectIdentifiers.id_aes256_CBC.equals(scheme.getAlgorithm()));

            PBKDF2Params kdf = PBKDF2Params.getInstance(function.getParameters());
            require(PKCSObjectIdentifiers.id_hmacWithSHA256.equals(kdf.getPrf().getAlgorithm()));
            BigInteger iterations = kdf.getIterationCount();
            require(iterations.signum() > 0 && iterations.compareTo(MAX_ITERATIONS) <= 0);

            byte[] iv = ASN1OctetString.getInstance(scheme.getParameters()).getOctets();
            return cipher(Cipher.DECRYPT_MODE, password, kdf.getSalt(), iterations.intValueExact(), iv);
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new BadCipherConfigurationException(
                    "Only PBES2 with PBKDF2, HMAC-SHA256, AES-256-CBC and at most " + MAX_ITERATIONS
                            + " iterations is supported",
                    e);
        }
    }

    private static void require(boolean supported) {
        if (!supported) {
            throw new IllegalArgumentException("Unsupported algorithm or iteration count");
        }
    }

    private static Cipher cipher(int mode, Password password, byte[] salt, int iterations, byte[] iv)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding", PROVIDER);
        cipher.init(mode, deriveKey(password, salt, iterations), new IvParameterSpec(iv));
        return cipher;
    }

    private static SecretKey deriveKey(Password password, byte[] salt, int iterations) throws GeneralSecurityException {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256", PROVIDER);
        char[] characters = password.getValue().toCharArray();
        PBEKeySpec spec = new PBEKeySpec(characters, salt, iterations, KEY_LENGTH_BIT);
        byte[] derived;
        try {
            derived = factory.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
            Arrays.fill(characters, '\0');
        }
        SecretKey key = new SecretKeySpec(derived, "AES"); // makes its own copy
        Arrays.fill(derived, (byte) 0);
        return key;
    }

    private static void requirePassword(Password password) {
        Validate.nonNull(password, "password");
        Validate.nonBlank(password.getValue(), () -> new IllegalArgumentException("Password cannot be blank"));
        Utf8.requireValid(password.getValue());
    }
}
