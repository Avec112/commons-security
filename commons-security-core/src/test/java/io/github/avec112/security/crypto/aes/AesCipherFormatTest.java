package io.github.avec112.security.crypto.aes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The format is {@code v1.<key size>.<Base64 of IV, salt and encrypted data>}. The header is authenticated. */
class AesCipherFormatTest {

    private static final PlainText PLAIN_TEXT = new PlainText("My secret text!");
    private static final Password PASSWORD = new Password("SecretPassword123");

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void decryptFollowsTheKeySizeInTheHeader(AesKeySize keySize) throws Exception {
        CipherText cipherText = AesCipher.withDefaults().withKeySize(keySize).encrypt(PLAIN_TEXT, PASSWORD);

        assertThat(cipherText.getValue()).startsWith("v1." + keySize.getKeySize() + ".");
        assertThat(AesCipher.withDefaults().decrypt(cipherText, PASSWORD)).isEqualTo(PLAIN_TEXT);
    }

    /** Pins the format, so that a change does not make existing data unreadable. */
    @Test
    void formatCanBeReadWithPlainJca() throws Exception {
        String value = AesCipher.withDefaults().encrypt(PLAIN_TEXT, PASSWORD).getValue();
        String header = "v1.256.";
        byte[] data = Base64.getDecoder().decode(value.substring(header.length()));
        byte[] salt = Arrays.copyOfRange(data, 12, 28);
        byte[] key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                .generateSecret(new PBEKeySpec(PASSWORD.getValue().toCharArray(), salt, 65536, 256))
                .getEncoded();

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, data, 0, 12));
        cipher.updateAAD(header.getBytes(StandardCharsets.US_ASCII));
        byte[] decrypted = cipher.doFinal(data, 28, data.length - 28);

        assertThat(new String(decrypted, StandardCharsets.UTF_8)).isEqualTo(PLAIN_TEXT.getValue());
    }

    @Test
    void removedHeaderIsDetected() throws Exception {
        String value = AesCipher.withDefaults().encrypt(PLAIN_TEXT, PASSWORD).getValue();
        CipherText withoutHeader = new CipherText(value.substring("v1.256.".length()));

        assertThrows(
                BadCipherTextException.class, () -> AesCipher.withDefaults().decrypt(withoutHeader, PASSWORD));
    }

    @Test
    @SuppressWarnings("deprecation")
    void headerAddedToOldDataIsDetected() throws Exception {
        String old =
                AesEncryptor.withPasswordAndText(PASSWORD, PLAIN_TEXT).encrypt().getValue();
        CipherText withHeader = new CipherText("v1.256." + old);

        assertThrows(
                BadCipherTextException.class, () -> AesCipher.withDefaults().decrypt(withHeader, PASSWORD));
    }

    @ParameterizedTest
    @ValueSource(strings = {"v2.256.AAAA", "v1.512.AAAA", "v1.256.", "v1.AAAA", ".", "v1.99999999999.AAAA"})
    void unknownFormatIsReportedAsBadCipherText(String value) {
        assertThrows(
                BadCipherTextException.class, () -> AesCipher.withDefaults().decrypt(new CipherText(value), PASSWORD));
    }

    @Test
    void surroundingWhitespaceIsIgnored() throws Exception {
        String value = AesCipher.withDefaults().encrypt(PLAIN_TEXT, PASSWORD).getValue();

        PlainText decrypted = AesCipher.withDefaults().decrypt(new CipherText(" " + value + "\n"), PASSWORD);

        assertThat(decrypted).isEqualTo(PLAIN_TEXT);
    }

    @ParameterizedTest
    @EnumSource(EncryptionMode.class)
    @SuppressWarnings("deprecation")
    void deprecatedDecryptorReadsTheNewFormat(EncryptionMode mode) throws Exception {
        CipherText cipherText = AesCipher.withDefaults().encrypt(PLAIN_TEXT, PASSWORD);

        PlainText decrypted = AesDecryptor.withPasswordAndCipherText(PASSWORD, cipherText)
                .withMode(mode)
                .decrypt();

        assertThat(decrypted).isEqualTo(PLAIN_TEXT);
    }
}
