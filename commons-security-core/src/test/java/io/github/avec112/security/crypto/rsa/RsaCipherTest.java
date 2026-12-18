package io.github.avec112.security.crypto.rsa;

import static org.junit.jupiter.api.Assertions.*;

import io.github.avec112.security.crypto.BouncyCastleProviderInitializer;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Unit tests for {@link RsaCipher}.
 * <p>
 * All tests are executed using the modern RSA transformation
 * {@code "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"} as defined in {@link RsaCipher}.
 * This ensures that encryption and decryption are verified against the
 * recommended OAEP-SHA256 padding scheme rather than legacy PKCS#1 v1.5.
 * <p>
 * The tests cover:
 * <ul>
 *   <li>Successful round-trip encryption and decryption across key sizes</li>
 *   <li>Failure when decrypting with the wrong private key</li>
 *   <li>Failure when cipher text is corrupted or tampered with</li>
 * </ul>
 * <p>
 * These tests guarantee that {@link RsaCipher} behaves correctly and securely
 * under normal and error conditions using the OAEP-SHA256 configuration.
 */
public class RsaCipherTest extends BouncyCastleProviderInitializer {

    @ParameterizedTest
    @EnumSource(RsaKeySize.class)
    void encryptAndDecrypt(RsaKeySize keySize) throws Exception {
        // Arrange
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(keySize.getKeySize());
        KeyPair keyPair = keyGen.generateKeyPair();

        RsaCipher cipher = RsaCipher.withDefaults();
        PlainText expected = new PlainText("Secret message for RSA");

        // Act
        CipherText encrypted = cipher.encrypt(expected, keyPair.getPublic());
        assertNotEquals(expected.getValue(), encrypted.getValue(), "Cipher text must differ from plain text");

        PlainText decrypted = cipher.decrypt(encrypted, keyPair.getPrivate());

        // Assert
        assertEquals(expected, decrypted, "Decrypted text must equal original plain text");
    }

    @Test
    void decryptFailsWithWrongPrivateKey() throws Exception {
        // Arrange
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(RsaKeySize.BIT_2048.getKeySize());
        KeyPair correct = keyGen.generateKeyPair();
        KeyPair wrong = keyGen.generateKeyPair();

        RsaCipher cipher = RsaCipher.withDefaults();
        PlainText expected = new PlainText("Integrity check");

        CipherText encrypted = cipher.encrypt(expected, correct.getPublic());

        // Act & Assert
        assertThrows(
                BadCipherTextException.class,
                () -> cipher.decrypt(encrypted, wrong.getPrivate()),
                "Decryption with wrong key should fail");
    }

    @Test
    void decryptFailsWithCorruptedCipherText() throws Exception {
        // Arrange
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(RsaKeySize.BIT_2048.getKeySize());
        KeyPair keyPair = keyGen.generateKeyPair();

        RsaCipher cipher = RsaCipher.withDefaults();
        PlainText expected = new PlainText("Corruption test");
        CipherText encrypted = cipher.encrypt(expected, keyPair.getPublic());

        // Corrupt the base64 value a bit
        String corrupted =
                encrypted.getValue().substring(0, encrypted.getValue().length() - 4) + "ABCD";

        // Act
        assertThrows(
                Exception.class,
                () -> cipher.decrypt(new CipherText(corrupted), keyPair.getPrivate()),
                "Decrypting corrupted cipher text should throw exception");
    }

    @ParameterizedTest
    @ValueSource(strings = {"Blåbærsyltetøy", "€ 100", "日本語", "A", "a\u0000b"})
    void encryptAndDecryptAnyNonBlankText(String text) throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(RsaKeySize.BIT_2048.getKeySize());
        KeyPair keyPair = keyGen.generateKeyPair();

        RsaCipher cipher = RsaCipher.withDefaults();
        PlainText expected = new PlainText(text);

        CipherText encrypted = cipher.encrypt(expected, keyPair.getPublic());

        assertEquals(expected, cipher.decrypt(encrypted, keyPair.getPrivate()));
    }

    /** A cipher text made for another key may be a larger number than the modulus. */
    @ParameterizedTest
    @ValueSource(ints = {256, 257})
    void cipherTextTooLargeForTheKeyIsReportedAsBadCipherText(int length) throws Exception {
        byte[] tooLarge = new byte[length];
        Arrays.fill(tooLarge, (byte) 0xFF);
        CipherText cipherText = new CipherText(EncodingUtil.base64Encode(tooLarge));
        PrivateKey privateKey = KeyGeneratorUtil.generateRsaKeyPair2048().getPrivate();

        assertThrows(
                BadCipherTextException.class, () -> RsaCipher.withDefaults().decrypt(cipherText, privateKey));
    }

    @Test
    void cipherTextHasAVersion() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();

        String value = RsaCipher.withDefaults()
                .encrypt(new PlainText("Secret"), keyPair.getPublic())
                .getValue();

        assertTrue(value.startsWith("v1."), value);
    }

    /** The format until 0.9.0. */
    @Test
    void decryptsCipherTextWithoutVersion() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();
        RsaCipher cipher = RsaCipher.withDefaults();
        PlainText expected = new PlainText("Secret");
        String value = cipher.encrypt(expected, keyPair.getPublic()).getValue();

        CipherText unversioned = new CipherText(value.substring("v1.".length()));

        assertEquals(expected, cipher.decrypt(unversioned, keyPair.getPrivate()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"v1.", "v2.AAAA", "AAAA.AAAA"})
    void unknownFormatIsReportedAsBadCipherText(String value) throws Exception {
        PrivateKey privateKey = KeyGeneratorUtil.generateRsaKeyPair2048().getPrivate();

        BadCipherTextException e = assertThrows(BadCipherTextException.class, () -> RsaCipher.withDefaults()
                .decrypt(new CipherText(value), privateKey));

        assertEquals("Unknown cipher text format", e.getMessage());
    }
}
