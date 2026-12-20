package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import java.security.KeyPair;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** An optional field that has not been filled in is also data, and must be possible to encrypt. */
class EmptyAndBlankTextTest {

    private static final Password PASSWORD = new Password("SecretPassword123");

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\n\t "})
    void aesWithPassword(String text) throws Exception {
        PlainText plainText = new PlainText(text);

        assertThat(CryptoUtil.aesDecrypt(CryptoUtil.aesEncrypt(plainText, PASSWORD), PASSWORD))
                .isEqualTo(plainText);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\n\t "})
    void aesWithKey(String text) throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        PlainText plainText = new PlainText(text);

        assertThat(CryptoUtil.aesDecrypt(CryptoUtil.aesEncrypt(plainText, key), key))
                .isEqualTo(plainText);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\n\t "})
    void rsa(String text) throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();
        PlainText plainText = new PlainText(text);

        assertThat(CryptoUtil.rsaDecrypt(CryptoUtil.rsaEncrypt(plainText, keyPair.getPublic()), keyPair.getPrivate()))
                .isEqualTo(plainText);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\n\t "})
    void ecies(String text) throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();
        PlainText plainText = new PlainText(text);

        assertThat(CryptoUtil.eciesDecrypt(
                        CryptoUtil.eciesEncrypt(plainText, keyPair.getPublic()), keyPair.getPrivate()))
                .isEqualTo(plainText);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\n\t "})
    void hybridAlsoAsJson(String text) throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();
        PlainText plainText = new PlainText(text);

        String json = CryptoUtil.hybridEncrypt(plainText, keyPair.getPublic()).toJson();

        assertThat(CryptoUtil.hybridDecrypt(HybridEncryptionResult.fromJson(json), keyPair.getPrivate()))
                .isEqualTo(plainText);
    }

    @Test
    void missingTextIsStillRejected() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        KeyPair ec = KeyGeneratorUtil.generateSecp256r1KeyPair();

        assertThatThrownBy(() -> new PlainText(null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> new CipherText(null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CryptoUtil.aesEncrypt((PlainText) null, PASSWORD))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CryptoUtil.aesEncrypt((PlainText) null, key)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CryptoUtil.rsaEncrypt(null, rsa.getPublic())).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CryptoUtil.eciesEncrypt(null, ec.getPublic()))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CryptoUtil.hybridEncrypt(null, rsa.getPublic()))
                .isInstanceOf(NullPointerException.class);
    }

    /** Encrypted data comes from outside, so empty data is damaged data, which can be caught with the other errors. */
    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\n\t "})
    void blankCipherTextIsDamagedData(String blank) throws Exception {
        CipherText cipherText = new CipherText(blank);
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        KeyPair ec = KeyGeneratorUtil.generateSecp256r1KeyPair();
        KeyPair pq = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();

        assertThatThrownBy(() -> CryptoUtil.aesDecrypt(cipherText, PASSWORD))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CryptoUtil.aesDecrypt(cipherText, key)).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CryptoUtil.aesDecrypt(cipherText, KeyRing.of("id", key)))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CryptoUtil.rsaDecrypt(cipherText, rsa.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CryptoUtil.eciesDecrypt(cipherText, ec.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CryptoUtil.postQuantumDecrypt(cipherText, pq.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
    }

    /** The same text gives the same signature, HMAC and digest as its bytes. */
    @ParameterizedTest
    @ValueSource(strings = {"", " ", "\n\t "})
    void blankTextCanBeSignedAndDigested(String text) throws Exception {
        byte[] bytes = text.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        KeyPair ed = KeyGeneratorUtil.generateEd25519KeyPair();
        SecretKey key = KeyGeneratorUtil.generateHmacKey();

        assertThat(CryptoUtil.verify(CryptoUtil.sign(text, ed.getPrivate()), bytes, ed.getPublic()))
                .isTrue();
        assertThat(CryptoUtil.verify(CryptoUtil.sign(bytes, ed.getPrivate()), text, ed.getPublic()))
                .isTrue();
        assertThat(CryptoUtil.hmac(text, key)).isEqualTo(CryptoUtil.hmac(bytes, key));
        assertThat(CryptoUtil.verifyHmac(CryptoUtil.hmac(bytes, key), text, key))
                .isTrue();
        assertThat(CryptoUtil.digest(text)).isEqualTo(CryptoUtil.digest(bytes));
    }
}
