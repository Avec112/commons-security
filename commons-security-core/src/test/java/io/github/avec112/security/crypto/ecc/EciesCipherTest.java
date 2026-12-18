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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests for ECIES encryption and decryption.
 */
class EciesCipherTest {

    private KeyPair keyPair256;
    private String testPlaintext;

    @BeforeEach
    void setUp() throws Exception {
        keyPair256 = KeyGeneratorUtil.generateSecp256r1KeyPair();
        testPlaintext = "Hello, ECIES encryption!";
    }

    @ParameterizedTest
    @EnumSource(
            value = EccCurve.class,
            names = {"SECP256R1", "SECP384R1", "SECP521R1"})
    void bytesRoundTrip(EccCurve curve) throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateEcKeyPair(curve);
        byte[] plaintext = testPlaintext.getBytes(StandardCharsets.UTF_8);

        byte[] ciphertext = EciesCipher.encrypt(plaintext, keyPair.getPublic());

        assertArrayEquals(plaintext, EciesCipher.decryptToBytes(ciphertext, keyPair.getPrivate()));
    }

    @Test
    void encryptionIsRandomized() throws Exception {
        PlainText plainText = new PlainText(testPlaintext);

        assertNotEquals(
                EciesCipher.encrypt(plainText, keyPair256.getPublic()),
                EciesCipher.encrypt(plainText, keyPair256.getPublic()));
    }

    @Test
    void largeTextRoundTrip() throws Exception {
        PlainText expected = new PlainText("X".repeat(10_000));

        CipherText cipherText = EciesCipher.encrypt(expected, keyPair256.getPublic());

        assertEquals(expected, EciesCipher.decrypt(cipherText, keyPair256.getPrivate()));
    }

    @Test
    void missingByteArgumentsAreRejected() {
        byte[] data = {1};

        assertThrows(NullPointerException.class, () -> EciesCipher.encrypt((byte[]) null, keyPair256.getPublic()));
        assertThrows(NullPointerException.class, () -> EciesCipher.encrypt(data, null));
        assertThrows(NullPointerException.class, () -> EciesCipher.decryptToBytes(null, keyPair256.getPrivate()));
        assertThrows(NullPointerException.class, () -> EciesCipher.decryptToBytes(data, null));
    }

    @Test
    void plainTextRoundTrip() throws Exception {
        PlainText expected = new PlainText(testPlaintext);

        CipherText cipherText = EciesCipher.encrypt(expected, keyPair256.getPublic());

        assertEquals(expected, EciesCipher.decrypt(cipherText, keyPair256.getPrivate()));
    }

    @Test
    void cipherTextIsTheBase64EncodedBytes() throws Exception {
        byte[] bytes = EciesCipher.encrypt(testPlaintext.getBytes(StandardCharsets.UTF_8), keyPair256.getPublic());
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
        assertThrows(MissingCipherTextException.class, () -> EciesCipher.decrypt(null, keyPair256.getPrivate()));
        assertThrows(
                BlankCipherTextException.class,
                () -> EciesCipher.decrypt(new CipherText(" "), keyPair256.getPrivate()));
        assertThrows(MissingPrivateKeyException.class, () -> EciesCipher.decrypt(cipherText, null));
    }
}
