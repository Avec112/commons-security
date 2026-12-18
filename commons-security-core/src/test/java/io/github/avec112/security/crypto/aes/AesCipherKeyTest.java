package io.github.avec112.security.crypto.aes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.MissingKeyException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Encryption with an AES key instead of a password. */
class AesCipherKeyTest {

    private static final AesCipher CIPHER = AesCipher.withDefaults();
    private static final PlainText PLAIN_TEXT = new PlainText("Secret æøå");
    private static final Password PASSWORD = new Password("password");

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void decryptsText(AesKeySize keySize) throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey(keySize);

        CipherText cipherText = CryptoUtil.aesEncrypt(PLAIN_TEXT, key);

        assertThat(cipherText.getValue()).startsWith("v1.key.");
        assertThat(CryptoUtil.aesDecrypt(cipherText, key)).isEqualTo(PLAIN_TEXT);
        assertThat(CIPHER.encrypt(PLAIN_TEXT, key)).isNotEqualTo(cipherText);
    }

    @Test
    void decryptsBytes() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        byte[] data = {0, -1, 127};

        byte[] encrypted = CIPHER.encrypt(data, key);

        assertThat(encrypted).startsWith(1, 0);
        assertThat(CIPHER.decryptToBytes(encrypted, key)).isEqualTo(data);
        assertThat(CIPHER.decryptToBytes(CIPHER.encrypt(new byte[0], key), key)).isEmpty();
    }

    @Test
    void wrongKeyIsBadCipherText() throws Exception {
        CipherText cipherText = CIPHER.encrypt(PLAIN_TEXT, KeyGeneratorUtil.generateAesKey());

        assertThatThrownBy(() -> CIPHER.decrypt(cipherText, KeyGeneratorUtil.generateAesKey()))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void dataForPasswordAndKeyAreNotMixed() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        CipherText withKey = CIPHER.encrypt(PLAIN_TEXT, key);
        CipherText withPassword = CIPHER.encrypt(PLAIN_TEXT, PASSWORD);
        byte[] bytesWithKey = CIPHER.encrypt(new byte[] {1}, key);
        byte[] bytesWithPassword = CIPHER.encrypt(new byte[] {1}, PASSWORD);

        assertThatThrownBy(() -> CIPHER.decrypt(withKey, PASSWORD)).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CIPHER.decrypt(withPassword, key)).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CIPHER.decryptToBytes(bytesWithKey, PASSWORD))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CIPHER.decryptToBytes(bytesWithPassword, key))
                .isInstanceOf(BadCipherTextException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"v1.key.", "v2.key.AAAA", "key"})
    void unknownFormatIsBadCipherText(String value) throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        assertThatThrownBy(() -> CIPHER.decrypt(new CipherText(value), key))
                .isInstanceOf(BadCipherTextException.class)
                .hasMessage("Unknown cipher text format");
    }

    @Test
    void rejectsKeysThatAreNotForAes() {
        SecretKey hmacKey = new SecretKeySpec(new byte[32], "HmacSHA256");
        SecretKey wrongLength = new SecretKeySpec(new byte[20], "AES");

        assertThatThrownBy(() -> CIPHER.encrypt(PLAIN_TEXT, hmacKey))
                .isInstanceOf(BadCipherConfigurationException.class);
        assertThatThrownBy(() -> CIPHER.encrypt(PLAIN_TEXT, wrongLength))
                .isInstanceOf(BadCipherConfigurationException.class);
        assertThatThrownBy(() -> CIPHER.encrypt(PLAIN_TEXT, (SecretKey) null)).isInstanceOf(MissingKeyException.class);
    }
}
