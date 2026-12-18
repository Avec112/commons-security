package io.github.avec112.security.crypto.hybrid;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.domain.CipherText;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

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
        assertThat(HybridEncryptionResult.fromJson(RESULT.toJson()))
                .usingRecursiveComparison()
                .isEqualTo(RESULT);
    }

    @ParameterizedTest
    @CsvSource({"BIT_128, GCM@128-bit", "BIT_192, GCM@192-bit", "BIT_256, GCM@256-bit"})
    void describe(AesKeySize keySize, String expected) throws Exception {
        HybridEncryptionResult result =
                new HybridEncryptionResult(new CipherText("cipherText"), "encryptedKey", keySize);

        assertThat(result.describe()).isEqualTo(expected);
    }
}
