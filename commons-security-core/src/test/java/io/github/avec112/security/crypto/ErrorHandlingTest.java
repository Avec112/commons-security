package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The same kind of error must be reported the same way by the whole library. */
class ErrorHandlingTest {

    @Test
    void wrongKeyTypeIsAnInvalidKeyForAllSignatures() throws GeneralSecurityException {
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair(); // must not declare a broader exception
        KeyPair ec = KeyGeneratorUtil.generateEcKeyPair();

        assertThatThrownBy(() -> SignatureUtil.signEcdsa("data", rsa.getPrivate()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.verifyEcdsa(new byte[64], "data", rsa.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.signEd25519("data", ec.getPrivate()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.verifyEd25519(new byte[64], "data", ec.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
    }

    @Test
    void tooLongTextForRsaIsAnInvalidArgument() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();

        // 190 bytes is the limit, and æ is two bytes
        CryptoUtil.rsaEncrypt(new PlainText("æ".repeat(95)), keyPair.getPublic());

        assertThatThrownBy(() -> CryptoUtil.rsaEncrypt(new PlainText("æ".repeat(96)), keyPair.getPublic()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("190 bytes");
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", "null", "not json", "{\"version\": ", "[]"})
    void invalidJsonIsBadCipherText(String json) {
        assertThatThrownBy(() -> HybridEncryptionResult.fromJson(json)).isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void encryptionErrorsAreGeneralSecurityExceptions() {
        assertThatThrownBy(() -> CryptoUtil.aesDecrypt(new CipherText("invalid"), new Password("password")))
                .isInstanceOf(GeneralSecurityException.class);
    }
}
