package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import java.security.KeyPair;
import javax.crypto.SecretKey;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

/** Encrypted text with characters that are not Base64 is corrupt, also if the rest of it can be decrypted. */
class InvalidBase64Test {

    private static final PlainText TEXT = new PlainText("Text");

    @Test
    void aesWithPassword() throws Exception {
        Password password = new Password("password");
        CipherText encrypted = CryptoUtil.aesEncrypt(TEXT, password);

        assertThat(CryptoUtil.aesDecrypt(wrap(encrypted), password)).isEqualTo(TEXT);
        assertRejected(() -> CryptoUtil.aesDecrypt(damage(encrypted), password));
    }

    @Test
    void aesWithKey() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        CipherText encrypted = CryptoUtil.aesEncrypt(TEXT, key);

        assertRejected(() -> CryptoUtil.aesDecrypt(damage(encrypted), key));
    }

    @Test
    void aesWithKeyRing() throws Exception {
        KeyRing keys = KeyRing.of("key", KeyGeneratorUtil.generateAesKey());
        CipherText encrypted = CryptoUtil.aesEncrypt(TEXT, keys);

        assertRejected(() -> CryptoUtil.aesDecrypt(damage(encrypted), keys));
    }

    @Test
    void rsa() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair2048();
        CipherText encrypted = CryptoUtil.rsaEncrypt(TEXT, keys.getPublic());

        assertRejected(() -> CryptoUtil.rsaDecrypt(damage(encrypted), keys.getPrivate()));
    }

    @Test
    void ecies() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEcKeyPair();
        CipherText encrypted = CryptoUtil.eciesEncrypt(TEXT, keys.getPublic());

        assertRejected(() -> CryptoUtil.eciesDecrypt(damage(encrypted), keys.getPrivate()));
    }

    @Test
    void postQuantum() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
        CipherText encrypted = CryptoUtil.postQuantumEncrypt(TEXT, keys.getPublic());

        assertRejected(() -> CryptoUtil.postQuantumDecrypt(damage(encrypted), keys.getPrivate()));
    }

    @Test
    void hybrid() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair2048();
        HybridEncryptionResult encrypted = CryptoUtil.hybridEncrypt(TEXT, keys.getPublic());
        JsonObject json = JsonParser.parseString(encrypted.toJson()).getAsJsonObject();
        JsonObject text = json.deepCopy();
        text.getAsJsonObject("cipherText")
                .addProperty(
                        "value", text.getAsJsonObject("cipherText").get("value").getAsString() + "!");
        JsonObject key = json.deepCopy();
        key.addProperty("encryptedKey", key.get("encryptedKey").getAsString() + "!");
        HybridEncryptionResult damagedText = HybridEncryptionResult.fromJson(text.toString());
        HybridEncryptionResult damagedKey = HybridEncryptionResult.fromJson(key.toString());

        assertRejected(() -> CryptoUtil.hybridDecrypt(damagedText, keys.getPrivate()));
        assertRejected(() -> CryptoUtil.hybridDecrypt(damagedKey, keys.getPrivate()));
    }

    private static CipherText wrap(CipherText cipherText) {
        return new CipherText(
                new StringBuilder(cipherText.getValue()).insert(20, "\r\n ").toString());
    }

    private static CipherText damage(CipherText cipherText) {
        return new CipherText(cipherText.getValue() + "!");
    }

    private static void assertRejected(ThrowingCallable decryption) {
        assertThatThrownBy(decryption)
                .isInstanceOf(BadCipherTextException.class)
                .hasMessage("The encrypted data is not valid Base64");
    }
}
