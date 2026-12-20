package io.github.avec112.security.crypto.hybrid;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import nl.jqno.equalsverifier.EqualsVerifier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HybridEncryptionResultTest {

    private static final HybridEncryptionResult RESULT =
            new HybridEncryptionResult(new CipherText("cipherText"), "encryptedKey", AesKeySize.BIT_256);

    @Test
    void jsonFormat() throws Exception {
        assertThat(RESULT.toJson()).isEqualToIgnoringWhitespace("""
                {
                  "version": "2.0",
                  "cipherText": { "value": "cipherText" },
                  "encryptedKey": "encryptedKey",
                  "aesKeySize": "BIT_256"
                }
                """);
    }

    @Test
    void jsonRoundTrip() throws Exception {
        assertThat(HybridEncryptionResult.fromJson(RESULT.toJson())).isEqualTo(RESULT);
    }

    @Test
    void equalsAndHashCode() {
        EqualsVerifier.forClass(HybridEncryptionResult.class).verify();
    }

    @Test
    void toStringHasNoData() {
        assertThat(RESULT.toString())
                .isEqualTo("HybridEncryptionResult(version=2.0, aesKeySize=BIT_256)")
                .doesNotContain("cipherText", "encryptedKey");
    }

    /** Otherwise an incomplete result is only rejected when it is decrypted, or gives NullPointerException. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "{}",
                "{\"version\": \"2.0\", \"cipherText\": {\"value\": \"x\"}, \"encryptedKey\": \"k\"}",
                "{\"version\": \"2.0\", \"cipherText\": {}, \"encryptedKey\": \"k\", \"aesKeySize\": \"BIT_256\"}",
                "{\"version\": \"2.0\", \"cipherText\": {\"value\": \"x\"}, \"aesKeySize\": \"BIT_256\"}",
                "{\"cipherText\": {\"value\": \"x\"}, \"encryptedKey\": \"k\", \"aesKeySize\": \"BIT_256\"}",
                "{\"version\": \"2.0\", \"cipherText\": {\"value\": \"x\"}, \"encryptedKey\": \"k\", \"aesKeySize\": \"BIT_1\"}"
            })
    void incompleteJsonIsRejected(String json) {
        assertThatThrownBy(() -> HybridEncryptionResult.fromJson(json)).isInstanceOf(BadCipherTextException.class);
    }
}
