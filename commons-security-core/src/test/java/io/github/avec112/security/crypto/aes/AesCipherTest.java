package io.github.avec112.security.crypto.aes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.BlankCipherTextException;
import io.github.avec112.security.crypto.error.BlankPlainTextException;
import io.github.avec112.security.crypto.error.MissingCipherTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class AesCipherTest {

    private static final PlainText PLAIN_TEXT = new PlainText("My secret text! æøå");
    private static final Password PASSWORD = new Password("SecretPassword123");

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void encryptAndDecrypt(AesKeySize keySize) throws Exception {
        AesCipher cipher = AesCipher.withDefaults().withKeySize(keySize);

        CipherText cipherText = cipher.encrypt(PLAIN_TEXT, PASSWORD);

        assertThat(cipher.decrypt(cipherText, PASSWORD)).isEqualTo(PLAIN_TEXT);
    }

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void readsDataFromAesEncryptor(AesKeySize keySize) throws Exception {
        CipherText cipherText = encryptWithAesEncryptor(keySize);

        PlainText decrypted = AesCipher.withDefaults().withKeySize(keySize).decrypt(cipherText, PASSWORD);

        assertThat(decrypted).isEqualTo(PLAIN_TEXT);
    }

    @Test
    void defaultKeySizeIs256Bit() throws Exception {
        PlainText decrypted = AesCipher.withDefaults().decrypt(encryptWithAesEncryptor(AesKeySize.BIT_256), PASSWORD);

        assertThat(decrypted).isEqualTo(PLAIN_TEXT);
    }

    @Test
    void withKeySizeDoesNotChangeTheOriginal() throws Exception {
        AesCipher original = AesCipher.withDefaults();

        original.withKeySize(AesKeySize.BIT_128);

        assertThat(original.decrypt(encryptWithAesEncryptor(AesKeySize.BIT_256), PASSWORD))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void wrongPasswordIsReportedAsBadCipherText() throws Exception {
        AesCipher cipher = AesCipher.withDefaults();
        CipherText cipherText = cipher.encrypt(PLAIN_TEXT, PASSWORD);

        assertThrows(BadCipherTextException.class, () -> cipher.decrypt(cipherText, new Password("wrong")));
    }

    @Test
    void tooShortCipherTextIsReportedAsBadCipherText() {
        CipherText cipherText = new CipherText(EncodingUtil.base64Encode(new byte[10]));

        assertThrows(
                BadCipherTextException.class, () -> AesCipher.withDefaults().decrypt(cipherText, PASSWORD));
    }

    @Test
    void missingOrBlankArgumentsAreRejected() {
        AesCipher cipher = AesCipher.withDefaults();
        CipherText cipherText = new CipherText("abc");

        assertThrows(MissingPlainTextException.class, () -> cipher.encrypt(null, PASSWORD));
        assertThrows(BlankPlainTextException.class, () -> cipher.encrypt(new PlainText(" "), PASSWORD));
        assertThrows(NullPointerException.class, () -> cipher.encrypt(PLAIN_TEXT, null));
        assertThrows(IllegalArgumentException.class, () -> cipher.encrypt(PLAIN_TEXT, new Password(" ")));
        assertThrows(MissingCipherTextException.class, () -> cipher.decrypt(null, PASSWORD));
        assertThrows(BlankCipherTextException.class, () -> cipher.decrypt(new CipherText(" "), PASSWORD));
        assertThrows(NullPointerException.class, () -> cipher.decrypt(cipherText, null));
        assertThrows(IllegalArgumentException.class, () -> cipher.decrypt(cipherText, new Password(" ")));
        assertThrows(NullPointerException.class, () -> cipher.withKeySize(null));
    }

    @SuppressWarnings("deprecation")
    private static CipherText encryptWithAesEncryptor(AesKeySize keySize) throws Exception {
        return AesEncryptor.withPasswordAndText(PASSWORD, PLAIN_TEXT)
                .withKeySize(keySize)
                .encrypt();
    }
}
