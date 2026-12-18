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
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.List;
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

        byte[] ciphertext = EciesCipher.withDefaults().encrypt(plaintext, keyPair.getPublic());

        assertArrayEquals(plaintext, EciesCipher.withDefaults().decryptToBytes(ciphertext, keyPair.getPrivate()));
    }

    @Test
    void encryptionIsRandomized() throws Exception {
        PlainText plainText = new PlainText(testPlaintext);

        assertNotEquals(
                EciesCipher.withDefaults().encrypt(plainText, keyPair256.getPublic()),
                EciesCipher.withDefaults().encrypt(plainText, keyPair256.getPublic()));
    }

    @Test
    void largeTextRoundTrip() throws Exception {
        PlainText expected = new PlainText("X".repeat(10_000));

        CipherText cipherText = EciesCipher.withDefaults().encrypt(expected, keyPair256.getPublic());

        assertEquals(expected, EciesCipher.withDefaults().decrypt(cipherText, keyPair256.getPrivate()));
    }

    @Test
    void missingByteArgumentsAreRejected() {
        byte[] data = {1};

        assertThrows(NullPointerException.class, () -> EciesCipher.withDefaults()
                .encrypt((byte[]) null, keyPair256.getPublic()));
        assertThrows(
                NullPointerException.class, () -> EciesCipher.withDefaults().encrypt(data, null));
        assertThrows(NullPointerException.class, () -> EciesCipher.withDefaults()
                .decryptToBytes(null, keyPair256.getPrivate()));
        assertThrows(
                NullPointerException.class, () -> EciesCipher.withDefaults().decryptToBytes(data, null));
    }

    @Test
    void plainTextRoundTrip() throws Exception {
        PlainText expected = new PlainText(testPlaintext);

        CipherText cipherText = EciesCipher.withDefaults().encrypt(expected, keyPair256.getPublic());

        assertEquals(expected, EciesCipher.withDefaults().decrypt(cipherText, keyPair256.getPrivate()));
    }

    /** The encoded data is the same in both variants. Only the version is written differently. */
    @Test
    void textAndBytesShareTheSameFormat() throws Exception {
        byte[] bytes = EciesCipher.withDefaults()
                .encrypt(testPlaintext.getBytes(StandardCharsets.UTF_8), keyPair256.getPublic());
        byte[] withoutVersion = Arrays.copyOfRange(bytes, 1, bytes.length);
        CipherText cipherText = new CipherText("v1." + EncodingUtil.base64Encode(withoutVersion));

        assertEquals(1, bytes[0]);
        assertEquals(
                new PlainText(testPlaintext), EciesCipher.withDefaults().decrypt(cipherText, keyPair256.getPrivate()));
    }

    @Test
    void cipherTextStartsWithTheVersion() throws Exception {
        CipherText cipherText =
                EciesCipher.withDefaults().encrypt(new PlainText(testPlaintext), keyPair256.getPublic());

        assertTrue(cipherText.getValue().startsWith("v1."));
    }

    @Test
    void unknownVersionIsRejected() throws Exception {
        String value = EciesCipher.withDefaults()
                .encrypt(new PlainText(testPlaintext), keyPair256.getPublic())
                .getValue();
        byte[] bytes = EciesCipher.withDefaults().encrypt(new byte[] {1, 2, 3}, keyPair256.getPublic());
        bytes[0] = 2;

        for (String unknown : List.of(value.replace("v1.", "v2."), value.substring(3), "v1.")) {
            assertThrows(BadCipherTextException.class, () -> EciesCipher.withDefaults()
                    .decrypt(new CipherText(unknown), keyPair256.getPrivate()));
        }
        assertThrows(BadCipherTextException.class, () -> EciesCipher.withDefaults()
                .decryptToBytes(bytes, keyPair256.getPrivate()));
        assertThrows(BadCipherTextException.class, () -> EciesCipher.withDefaults()
                .decryptToBytes(new byte[0], keyPair256.getPrivate()));
    }

    @Test
    void everyAlteredByteIsDetected() throws Exception {
        byte[] bytes = EciesCipher.withDefaults().encrypt(new byte[] {1, 2, 3}, keyPair256.getPublic());

        for (int i = 0; i < bytes.length; i++) {
            byte[] altered = bytes.clone();
            altered[i] ^= 1;
            assertThrows(
                    BadCipherTextException.class,
                    () -> EciesCipher.withDefaults().decryptToBytes(altered, keyPair256.getPrivate()),
                    "byte " + i);
        }
    }

    @Test
    void emptyBytesRoundTrip() throws Exception {
        byte[] bytes = EciesCipher.withDefaults().encrypt(new byte[0], keyPair256.getPublic());

        assertEquals(0, EciesCipher.withDefaults().decryptToBytes(bytes, keyPair256.getPrivate()).length);
    }

    /** secp256k1 has the same size as secp256r1, but is another curve. */
    @Test
    void unsupportedCurveIsReportedAsBadConfiguration() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "BC");
        generator.initialize(new ECGenParameterSpec("secp256k1"));
        KeyPair keyPair = generator.generateKeyPair();

        assertThrows(BadCipherConfigurationException.class, () -> EciesCipher.withDefaults()
                .encrypt(new PlainText(testPlaintext), keyPair.getPublic()));
    }

    @Test
    void wrongKeyIsReportedAsBadCipherText() throws Exception {
        CipherText cipherText =
                EciesCipher.withDefaults().encrypt(new PlainText(testPlaintext), keyPair256.getPublic());
        KeyPair other = KeyGeneratorUtil.generateSecp256r1KeyPair();

        assertThrows(
                BadCipherTextException.class, () -> EciesCipher.withDefaults().decrypt(cipherText, other.getPrivate()));
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 64, 65, 70, 100})
    void invalidCipherTextIsReportedAsBadCipherText(int length) {
        CipherText cipherText = new CipherText("v1." + EncodingUtil.base64Encode(new byte[length]));

        assertThrows(BadCipherTextException.class, () -> EciesCipher.withDefaults()
                .decrypt(cipherText, keyPair256.getPrivate()));
    }

    @Test
    void keyOfWrongTypeIsReportedAsBadConfiguration() throws Exception {
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        CipherText cipherText =
                EciesCipher.withDefaults().encrypt(new PlainText(testPlaintext), keyPair256.getPublic());

        assertThrows(BadCipherConfigurationException.class, () -> EciesCipher.withDefaults()
                .encrypt(new PlainText(testPlaintext), rsa.getPublic()));
        assertThrows(BadCipherConfigurationException.class, () -> EciesCipher.withDefaults()
                .decrypt(cipherText, rsa.getPrivate()));
    }

    @Test
    void missingOrBlankArgumentsAreRejected() {
        PlainText plainText = new PlainText(testPlaintext);
        CipherText cipherText = new CipherText("abc");

        assertThrows(MissingPlainTextException.class, () -> EciesCipher.withDefaults()
                .encrypt((PlainText) null, keyPair256.getPublic()));
        assertThrows(BlankPlainTextException.class, () -> EciesCipher.withDefaults()
                .encrypt(new PlainText(" "), keyPair256.getPublic()));
        assertThrows(MissingPublicKeyException.class, () -> EciesCipher.withDefaults()
                .encrypt(plainText, null));
        assertThrows(MissingCipherTextException.class, () -> EciesCipher.withDefaults()
                .decrypt(null, keyPair256.getPrivate()));
        assertThrows(BlankCipherTextException.class, () -> EciesCipher.withDefaults()
                .decrypt(new CipherText(" "), keyPair256.getPrivate()));
        assertThrows(MissingPrivateKeyException.class, () -> EciesCipher.withDefaults()
                .decrypt(cipherText, null));
    }
}
