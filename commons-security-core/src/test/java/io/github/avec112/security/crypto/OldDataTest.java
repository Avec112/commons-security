package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.aes.AesDecryptor;
import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.aes.EncryptionMode;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

/** Every encryption format the library has written must remain readable. */
class OldDataTest {

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void aesGcm(AesKeySize keySize) throws Exception {
        CipherText cipherText = new CipherText(OldData.get("aes.GCM." + keySize));

        assertThat(AesCipher.withDefaults().withKeySize(keySize).decrypt(cipherText, OldData.PASSWORD))
                .isEqualTo(OldData.PLAIN_TEXT);
    }

    @ParameterizedTest
    @CsvSource({"GCM, BIT_128", "GCM, BIT_192", "GCM, BIT_256", "CTR, BIT_128", "CTR, BIT_192", "CTR, BIT_256"})
    void aesWithDecryptor(EncryptionMode mode, AesKeySize keySize) throws Exception {
        CipherText cipherText = new CipherText(OldData.get("aes." + mode + "." + keySize));

        assertThat(AesDecryptor.withPasswordAndCipherText(OldData.PASSWORD, cipherText)
                        .withMode(mode)
                        .withKeySize(keySize)
                        .decrypt())
                .isEqualTo(OldData.PLAIN_TEXT);
    }

    @Test
    void aesWithFacade() throws Exception {
        CipherText cipherText = new CipherText(OldData.get("aes.GCM.BIT_256"));

        assertThat(CryptoUtil.aesDecrypt(cipherText, OldData.PASSWORD)).isEqualTo(OldData.PLAIN_TEXT);
    }

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void hybridGcm(AesKeySize keySize) throws Exception {
        HybridEncryptionResult result = HybridEncryptionResult.fromJson(OldData.get("hybrid.GCM." + keySize));

        assertThat(CryptoUtil.hybridDecrypt(result, OldData.rsaPrivateKey())).isEqualTo(OldData.PLAIN_TEXT);
    }

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void hybridCtr(AesKeySize keySize) throws Exception {
        HybridEncryptionResult result = HybridEncryptionResult.fromJson(OldData.get("hybrid.CTR." + keySize));

        assertThat(HybridCipher.withDefaults().allowCtrDecryption().decrypt(result, OldData.rsaPrivateKey()))
                .isEqualTo(OldData.PLAIN_TEXT);
    }

    @Test
    void rsa() throws Exception {
        assertThat(CryptoUtil.rsaDecrypt(new CipherText(OldData.get("rsa")), OldData.rsaPrivateKey()))
                .isEqualTo(OldData.PLAIN_TEXT);
    }

    @Test
    void ecies() throws Exception {
        assertThat(CryptoUtil.eciesDecrypt(new CipherText(OldData.get("ecies")), OldData.ecPrivateKey()))
                .isEqualTo(OldData.PLAIN_TEXT);
    }
}
