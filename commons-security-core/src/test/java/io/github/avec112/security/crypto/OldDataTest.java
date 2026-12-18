package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.aes.AesDecryptor;
import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.aes.EncryptionMode;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import java.security.PublicKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Everything the library has encrypted or signed must remain readable and verifiable. */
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

    @ParameterizedTest
    @ValueSource(strings = {"secp256r1", "secp384r1", "secp521r1"})
    void ecdsaSignature(String curve) throws Exception {
        String key = "ecdsa." + curve;
        PublicKey publicKey = OldData.publicKey("EC", key);

        assertThat(CryptoUtil.verifyEcdsa(OldData.signature(key), "Old data", publicKey))
                .isTrue();
        assertThat(CryptoUtil.verifyEcdsa(OldData.signature(key), "Altered data", publicKey))
                .isFalse();
    }

    @Test
    void ed25519Signature() throws Exception {
        assertThat(CryptoUtil.verifyEd25519(
                        OldData.signature("ed25519"), "Old data", OldData.publicKey("Ed25519", "ed25519")))
                .isTrue();
    }

    @Test
    void rsaSignature() throws Exception {
        assertThat(CryptoUtil.verify(OldData.signature("rsaPss"), "Old data", OldData.publicKey("RSA", "rsaPss")))
                .isTrue();
    }
}
