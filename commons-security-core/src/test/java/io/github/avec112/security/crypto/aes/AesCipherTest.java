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
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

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

    @Test
    void withKeySizeDoesNotChangeTheOriginal() throws Exception {
        AesCipher original = AesCipher.withDefaults();

        original.withKeySize(AesKeySize.BIT_128);

        assertThat(original.encrypt(PLAIN_TEXT, PASSWORD).getValue()).startsWith("v1.256.");
    }

    @Test
    void wrongPasswordIsReportedAsBadCipherText() throws Exception {
        AesCipher cipher = AesCipher.withDefaults();
        CipherText cipherText = cipher.encrypt(PLAIN_TEXT, PASSWORD);

        assertThrows(BadCipherTextException.class, () -> cipher.decrypt(cipherText, new Password("wrong")));
    }

    @ParameterizedTest
    @ValueSource(ints = {10, 16, 28, 43})
    void tooShortCipherTextIsReportedAsBadCipherText(int length) {
        CipherText cipherText = new CipherText("v1.256." + EncodingUtil.base64Encode(new byte[length]));

        assertThrows(
                BadCipherTextException.class, () -> AesCipher.withDefaults().decrypt(cipherText, PASSWORD));
    }

    @Test
    void missingOrBlankArgumentsAreRejected() {
        AesCipher cipher = AesCipher.withDefaults();
        CipherText cipherText = new CipherText("abc");

        assertThrows(MissingPlainTextException.class, () -> cipher.encrypt((PlainText) null, PASSWORD));
        assertThrows(BlankPlainTextException.class, () -> cipher.encrypt(new PlainText(" "), PASSWORD));
        assertThrows(NullPointerException.class, () -> cipher.encrypt(PLAIN_TEXT, (Password) null));
        assertThrows(IllegalArgumentException.class, () -> cipher.encrypt(PLAIN_TEXT, new Password(" ")));
        assertThrows(MissingCipherTextException.class, () -> cipher.decrypt(null, PASSWORD));
        assertThrows(BlankCipherTextException.class, () -> cipher.decrypt(new CipherText(" "), PASSWORD));
        assertThrows(NullPointerException.class, () -> cipher.decrypt(cipherText, (Password) null));
        assertThrows(IllegalArgumentException.class, () -> cipher.decrypt(cipherText, new Password(" ")));
        assertThrows(NullPointerException.class, () -> cipher.withKeySize(null));
    }

    /** Includes bytes that are not valid UTF-8. */
    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void bytesRoundTrip(AesKeySize keySize) throws Exception {
        byte[] expected = {0, -1, 127, -128, 0};

        byte[] encrypted = AesCipher.withDefaults().withKeySize(keySize).encrypt(expected, PASSWORD);

        assertThat(encrypted).startsWith(1, keySize.getKeySize() / 8);
        assertThat(AesCipher.withDefaults().decryptToBytes(encrypted, PASSWORD)).isEqualTo(expected);
    }

    @Test
    void emptyBytesRoundTrip() throws Exception {
        byte[] encrypted = AesCipher.withDefaults().encrypt(new byte[0], PASSWORD);

        assertThat(AesCipher.withDefaults().decryptToBytes(encrypted, PASSWORD)).isEmpty();
    }

    /** One position in each part: version, key size, salt, IV, encrypted data and tag. */
    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 18, 30, 34})
    void alteredByteIsDetected(int position) throws Exception {
        byte[] encrypted = AesCipher.withDefaults().encrypt(new byte[] {1, 2, 3}, PASSWORD);
        encrypted[position] ^= 8; // turns the key size 32 into an unknown one

        assertThrows(
                BadCipherTextException.class, () -> AesCipher.withDefaults().decryptToBytes(encrypted, PASSWORD));
    }

    @Test
    void alteredKeySizeInBytesIsDetected() throws Exception {
        byte[] encrypted = AesCipher.withDefaults().encrypt(new byte[] {1, 2, 3}, PASSWORD);
        encrypted[1] = 16;

        assertThrows(
                BadCipherTextException.class, () -> AesCipher.withDefaults().decryptToBytes(encrypted, PASSWORD));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 17, 45})
    void tooShortBytesAreReportedAsBadCipherText(int length) {
        byte[] data = Arrays.copyOf(new byte[] {1, 32}, length);

        assertThrows(
                BadCipherTextException.class, () -> AesCipher.withDefaults().decryptToBytes(data, PASSWORD));
    }

    @Test
    void missingByteArgumentsAreRejected() {
        AesCipher cipher = AesCipher.withDefaults();

        assertThrows(NullPointerException.class, () -> cipher.encrypt((byte[]) null, PASSWORD));
        assertThrows(NullPointerException.class, () -> cipher.encrypt(new byte[1], (Password) null));
        assertThrows(NullPointerException.class, () -> cipher.decryptToBytes(null, PASSWORD));
        assertThrows(NullPointerException.class, () -> cipher.decryptToBytes(new byte[1], (Password) null));
    }
}
