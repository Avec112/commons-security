package io.github.avec112.security.crypto.hybrid;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.BlankPlainTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.crypto.error.MissingPrivateKeyException;
import io.github.avec112.security.crypto.error.MissingPublicKeyException;
import io.github.avec112.security.crypto.rsa.RsaCipher;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class HybridCipherTest {

    private static final PlainText PLAIN_TEXT = new PlainText("plainText");

    private static KeyPair keyPair;

    @BeforeAll
    static void generateKeys() throws Exception {
        keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();
    }

    @Test
    void defaultsAreGcmWith256BitKey() throws Exception {
        HybridEncryptionResult result = HybridCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());

        assertThat(result.describe()).isEqualTo("GCM@256-bit");
    }

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void decryptFollowsTheKeySizeInTheResult(AesKeySize keySize) throws Exception {
        HybridEncryptionResult result =
                HybridCipher.withDefaults().withKeySize(keySize).encrypt(PLAIN_TEXT, keyPair.getPublic());

        assertThat(result.getAesKeySize()).isEqualTo(keySize);
        assertThat(HybridCipher.withDefaults().decrypt(result, keyPair.getPrivate()))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void withKeySizeDoesNotChangeTheOriginal() throws Exception {
        HybridCipher original = HybridCipher.withDefaults();

        original.withKeySize(AesKeySize.BIT_128);

        assertThat(original.encrypt(PLAIN_TEXT, keyPair.getPublic()).getAesKeySize())
                .isEqualTo(AesKeySize.BIT_256);
    }

    /** The parts of the result that are not encrypted are authenticated. */
    @Test
    void alteredKeySizeIsDetected() throws Exception {
        HybridEncryptionResult altered = encryptAndAlter("BIT_256", "BIT_128");

        assertThrows(
                BadCipherTextException.class, () -> HybridCipher.withDefaults().decrypt(altered, keyPair.getPrivate()));
    }

    @Test
    void unknownVersionIsRejected() throws Exception {
        HybridEncryptionResult altered = encryptAndAlter("\"version\": \"2.0\"", "\"version\": \"3.0\"");

        BadCipherTextException e = assertThrows(
                BadCipherTextException.class, () -> HybridCipher.withDefaults().decrypt(altered, keyPair.getPrivate()));

        assertThat(e).hasMessageContaining("3.0");
    }

    @Test
    void alteredCipherTextIsDetected() throws Exception {
        HybridEncryptionResult result = HybridCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());
        byte[] data = EncodingUtil.base64Decode(result.getCipherText().getValue());
        data[12] ^= 1; // the first encrypted byte, after the IV
        HybridEncryptionResult altered =
                HybridEncryptionResult.fromJson("{\"version\": \"2.0\", \"cipherText\": {\"value\": \""
                        + EncodingUtil.base64Encode(data) + "\"}, \"encryptedKey\": \"" + result.getEncryptedKey()
                        + "\", \"aesKeySize\": \"BIT_256\"}");

        assertThrows(
                BadCipherTextException.class, () -> HybridCipher.withDefaults().decrypt(altered, keyPair.getPrivate()));
    }

    /** Pins the format, so that a change does not make existing data unreadable. */
    @Test
    void formatCanBeReadWithPlainJca() throws Exception {
        HybridEncryptionResult result = HybridCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());
        PlainText encodedKey =
                RsaCipher.withDefaults().decrypt(new CipherText(result.getEncryptedKey()), keyPair.getPrivate());
        SecretKeySpec key = new SecretKeySpec(EncodingUtil.base64Decode(encodedKey.getValue()), "AES");
        byte[] data = EncodingUtil.base64Decode(result.getCipherText().getValue());

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, data, 0, 12));
        cipher.updateAAD("hybrid.2.0.256".getBytes(StandardCharsets.US_ASCII));
        byte[] decrypted = cipher.doFinal(data, 12, data.length - 12);

        assertThat(new String(decrypted, StandardCharsets.UTF_8)).isEqualTo(PLAIN_TEXT.getValue());
    }

    @Test
    void wrongPrivateKeyIsReportedAsBadCipherText() throws Exception {
        HybridEncryptionResult result = HybridCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());
        KeyPair other = KeyGeneratorUtil.generateRsaKeyPair2048();

        assertThrows(
                BadCipherTextException.class, () -> HybridCipher.withDefaults().decrypt(result, other.getPrivate()));
    }

    @Test
    void incompleteJsonIsReportedAsBadCipherText() throws Exception {
        HybridEncryptionResult result = HybridEncryptionResult.fromJson("{}");

        assertThrows(
                BadCipherTextException.class, () -> HybridCipher.withDefaults().decrypt(result, keyPair.getPrivate()));
    }

    @Test
    void missingArgumentsAreRejected() throws Exception {
        HybridCipher cipher = HybridCipher.withDefaults();
        HybridEncryptionResult result = cipher.encrypt(PLAIN_TEXT, keyPair.getPublic());

        assertThrows(MissingPlainTextException.class, () -> cipher.encrypt((PlainText) null, keyPair.getPublic()));
        assertThrows(BlankPlainTextException.class, () -> cipher.encrypt(new PlainText(" "), keyPair.getPublic()));
        assertThrows(MissingPublicKeyException.class, () -> cipher.encrypt(PLAIN_TEXT, null));
        assertThrows(NullPointerException.class, () -> cipher.decrypt(null, keyPair.getPrivate()));
        assertThrows(MissingPrivateKeyException.class, () -> cipher.decrypt(result, null));
        assertThrows(NullPointerException.class, () -> cipher.withKeySize(null));
    }

    /** Includes bytes that are not valid UTF-8. */
    @Test
    void bytesRoundTripThroughJson() throws Exception {
        byte[] expected = {0, -1, 127, -128, 0};

        String json = HybridCipher.withDefaults()
                .encrypt(expected, keyPair.getPublic())
                .toJson();

        assertThat(HybridCipher.withDefaults()
                        .decryptToBytes(HybridEncryptionResult.fromJson(json), keyPair.getPrivate()))
                .isEqualTo(expected);
    }

    @Test
    void emptyBytesRoundTrip() throws Exception {
        HybridEncryptionResult result = HybridCipher.withDefaults().encrypt(new byte[0], keyPair.getPublic());

        assertThat(HybridCipher.withDefaults().decryptToBytes(result, keyPair.getPrivate()))
                .isEmpty();
    }

    @Test
    void missingByteArgumentsAreRejected() {
        HybridCipher cipher = HybridCipher.withDefaults();

        assertThrows(NullPointerException.class, () -> cipher.encrypt((byte[]) null, keyPair.getPublic()));
        assertThrows(MissingPublicKeyException.class, () -> cipher.encrypt(new byte[1], null));
    }

    private static HybridEncryptionResult encryptAndAlter(String target, String replacement) throws Exception {
        String json = HybridCipher.withDefaults()
                .encrypt(PLAIN_TEXT, keyPair.getPublic())
                .toJson();
        assertThat(json).contains(target);
        return HybridEncryptionResult.fromJson(json.replace(target, replacement));
    }

    /** The result has its own version, which also covers the encrypted key. */
    @Test
    void encryptedKeyHasNoVersionOfItsOwn() throws Exception {
        HybridEncryptionResult result = HybridCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());

        assertThat(result.getEncryptedKey()).doesNotContain(".");
    }
}
