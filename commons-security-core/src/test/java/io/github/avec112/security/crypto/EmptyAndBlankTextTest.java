package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.MissingCipherTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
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
        PlainText missing = new PlainText(null);
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        KeyPair ec = KeyGeneratorUtil.generateSecp256r1KeyPair();

        assertThatThrownBy(() -> CryptoUtil.aesEncrypt(missing, PASSWORD))
                .isInstanceOf(MissingPlainTextException.class);
        assertThatThrownBy(() -> CryptoUtil.aesEncrypt(missing, key)).isInstanceOf(MissingPlainTextException.class);
        assertThatThrownBy(() -> CryptoUtil.rsaEncrypt(missing, rsa.getPublic()))
                .isInstanceOf(MissingPlainTextException.class);
        assertThatThrownBy(() -> CryptoUtil.eciesEncrypt(missing, ec.getPublic()))
                .isInstanceOf(MissingPlainTextException.class);
        assertThatThrownBy(() -> CryptoUtil.hybridEncrypt(missing, rsa.getPublic()))
                .isInstanceOf(MissingPlainTextException.class);
    }

    /** Blank plain text is accepted, and blank cipher text has its own exception. */
    @Test
    void missingTextIsNotDescribedAsBlank() {
        assertThat(new MissingPlainTextException()).hasMessage("plainText cannot be null");
        assertThat(new MissingCipherTextException()).hasMessage("cipherText cannot be null");
    }
}
