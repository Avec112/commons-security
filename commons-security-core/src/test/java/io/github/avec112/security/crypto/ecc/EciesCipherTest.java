package io.github.avec112.security.crypto.ecc;

import static org.junit.jupiter.api.Assertions.*;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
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
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests for ECIES encryption and decryption.
 */
@SuppressWarnings("deprecation") // the String methods must keep working until they are removed
class EciesCipherTest {

    private KeyPair keyPair256;
    private KeyPair keyPair384;
    private String testPlaintext;

    @BeforeEach
    void setUp() throws Exception {
        keyPair256 = KeyGeneratorUtil.generateSecp256r1KeyPair();
        keyPair384 = KeyGeneratorUtil.generateSecp384r1KeyPair();
        testPlaintext = "Hello, ECIES encryption!";
    }

    @Test
    void testEncryptAndDecryptWithSecp256r1() throws Exception {
        // Encrypt
        byte[] ciphertext = EciesCipher.encrypt(testPlaintext, keyPair256.getPublic());

        // Verify ciphertext is not null and not empty
        assertNotNull(ciphertext);
        assertTrue(ciphertext.length > 0);

        // Decrypt
        String decrypted = EciesCipher.decrypt(ciphertext, keyPair256.getPrivate());

        // Verify
        assertEquals(testPlaintext, decrypted, "Decrypted text should match original plaintext");
    }

    @Test
    void testEncryptAndDecryptWithSecp384r1() throws Exception {
        byte[] ciphertext = EciesCipher.encrypt(testPlaintext, keyPair384.getPublic());

        assertNotNull(ciphertext);
        assertTrue(ciphertext.length > 0);

        String decrypted = EciesCipher.decrypt(ciphertext, keyPair384.getPrivate());
        assertEquals(testPlaintext, decrypted);
    }

    @Test
    void testEncryptAndDecryptBytes() throws Exception {
        byte[] plaintext = testPlaintext.getBytes(StandardCharsets.UTF_8);

        // Encrypt
        byte[] ciphertext = EciesCipher.encrypt(plaintext, keyPair256.getPublic());

        // Decrypt
        byte[] decrypted = EciesCipher.decryptToBytes(ciphertext, keyPair256.getPrivate());

        // Verify
        assertArrayEquals(plaintext, decrypted, "Decrypted bytes should match original plaintext bytes");
    }

    @Test
    void testEncryptProducesDifferentCiphertext() throws Exception {
        // ECIES includes random ephemeral keys, so each encryption should produce different ciphertext
        byte[] ciphertext1 = EciesCipher.encrypt(testPlaintext, keyPair256.getPublic());
        byte[] ciphertext2 = EciesCipher.encrypt(testPlaintext, keyPair256.getPublic());

        // Ciphertexts should be different
        assertFalse(Arrays.equals(ciphertext1, ciphertext2), "ECIES should produce different ciphertexts");

        // But both should decrypt to same plaintext
        String decrypted1 = EciesCipher.decrypt(ciphertext1, keyPair256.getPrivate());
        String decrypted2 = EciesCipher.decrypt(ciphertext2, keyPair256.getPrivate());

        assertEquals(testPlaintext, decrypted1);
        assertEquals(testPlaintext, decrypted2);
    }

    @Test
    void testDecryptWithWrongKey() throws Exception {
        byte[] ciphertext = EciesCipher.encrypt(testPlaintext, keyPair256.getPublic());

        // Try to decrypt with a different key pair
        KeyPair wrongKeyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();

        assertThrows(
                Exception.class,
                () -> {
                    EciesCipher.decrypt(ciphertext, wrongKeyPair.getPrivate());
                },
                "Decryption with wrong key should fail");
    }

    @Test
    void testEncryptEmptyString() throws Exception {
        String emptyString = "";
        byte[] ciphertext = EciesCipher.encrypt(emptyString, keyPair256.getPublic());

        assertNotNull(ciphertext);

        String decrypted = EciesCipher.decrypt(ciphertext, keyPair256.getPrivate());
        assertEquals(emptyString, decrypted);
    }

    @Test
    void testEncryptLargeData() throws Exception {
        // Create a large string (10KB)
        StringBuilder largeData = new StringBuilder();
        for (int i = 0; i < 10000; i++) {
            largeData.append("X");
        }
        String largePlaintext = largeData.toString();

        byte[] ciphertext = EciesCipher.encrypt(largePlaintext, keyPair256.getPublic());

        assertNotNull(ciphertext);
        assertTrue(ciphertext.length > 0);

        String decrypted = EciesCipher.decrypt(ciphertext, keyPair256.getPrivate());
        assertEquals(largePlaintext, decrypted);
    }

    @Test
    void testEncryptWithNullPlaintext() {
        assertThrows(NullPointerException.class, () -> {
            EciesCipher.encrypt((String) null, keyPair256.getPublic());
        });
    }

    @Test
    void testEncryptWithNullPublicKey() {
        assertThrows(NullPointerException.class, () -> {
            EciesCipher.encrypt(testPlaintext, null);
        });
    }

    @Test
    void testDecryptWithNullCiphertext() {
        assertThrows(NullPointerException.class, () -> {
            EciesCipher.decrypt((byte[]) null, keyPair256.getPrivate());
        });
    }

    @Test
    void testDecryptWithNullPrivateKey() throws Exception {
        byte[] ciphertext = EciesCipher.encrypt(testPlaintext, keyPair256.getPublic());

        assertThrows(NullPointerException.class, () -> {
            EciesCipher.decrypt(ciphertext, null);
        });
    }

    @Test
    void plainTextRoundTrip() throws Exception {
        PlainText expected = new PlainText(testPlaintext);

        CipherText cipherText = EciesCipher.encrypt(expected, keyPair256.getPublic());

        assertEquals(expected, EciesCipher.decrypt(cipherText, keyPair256.getPrivate()));
    }

    @Test
    void cipherTextIsTheBase64EncodedBytes() throws Exception {
        byte[] bytes = EciesCipher.encrypt(testPlaintext, keyPair256.getPublic());
        CipherText cipherText = new CipherText(EncodingUtil.base64Encode(bytes));

        assertEquals(new PlainText(testPlaintext), EciesCipher.decrypt(cipherText, keyPair256.getPrivate()));
    }

    @Test
    void wrongKeyIsReportedAsBadCipherText() throws Exception {
        CipherText cipherText = EciesCipher.encrypt(new PlainText(testPlaintext), keyPair256.getPublic());
        KeyPair other = KeyGeneratorUtil.generateSecp256r1KeyPair();

        assertThrows(BadCipherTextException.class, () -> EciesCipher.decrypt(cipherText, other.getPrivate()));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 64, 65, 70, 100})
    void invalidCipherTextIsReportedAsBadCipherText(int length) {
        CipherText cipherText = new CipherText(EncodingUtil.base64Encode(new byte[length]));

        assertThrows(BadCipherTextException.class, () -> EciesCipher.decrypt(cipherText, keyPair256.getPrivate()));
    }

    @Test
    void keyOfWrongTypeIsReportedAsBadConfiguration() throws Exception {
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        CipherText cipherText = EciesCipher.encrypt(new PlainText(testPlaintext), keyPair256.getPublic());

        assertThrows(
                BadCipherConfigurationException.class,
                () -> EciesCipher.encrypt(new PlainText(testPlaintext), rsa.getPublic()));
        assertThrows(BadCipherConfigurationException.class, () -> EciesCipher.decrypt(cipherText, rsa.getPrivate()));
    }

    @Test
    void missingOrBlankArgumentsAreRejected() {
        PlainText plainText = new PlainText(testPlaintext);
        CipherText cipherText = new CipherText("abc");

        assertThrows(
                MissingPlainTextException.class, () -> EciesCipher.encrypt((PlainText) null, keyPair256.getPublic()));
        assertThrows(
                BlankPlainTextException.class, () -> EciesCipher.encrypt(new PlainText(" "), keyPair256.getPublic()));
        assertThrows(MissingPublicKeyException.class, () -> EciesCipher.encrypt(plainText, null));
        assertThrows(
                MissingCipherTextException.class,
                () -> EciesCipher.decrypt((CipherText) null, keyPair256.getPrivate()));
        assertThrows(
                BlankCipherTextException.class,
                () -> EciesCipher.decrypt(new CipherText(" "), keyPair256.getPrivate()));
        assertThrows(MissingPrivateKeyException.class, () -> EciesCipher.decrypt(cipherText, null));
    }
}
