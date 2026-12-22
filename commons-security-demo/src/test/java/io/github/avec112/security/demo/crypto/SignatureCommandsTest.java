package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.demo.CliResult;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SignatureCommandsTest {

    @TempDir
    Path directory;

    @ParameterizedTest
    @EnumSource(
            value = KeyAlgorithm.class,
            names = {"X_WING"}, // only for encryption
            mode = EnumSource.Mode.EXCLUDE)
    void verifiesOnlyTheSignedText(KeyAlgorithm algorithm) {
        TestKeys keys = TestKeys.generate(directory, algorithm.name());
        CliResult signed = CliResult.run(
                "crypto",
                "sign",
                "--text",
                "Signed text",
                "--private-key",
                keys.privateKey(),
                "--password",
                TestKeys.PASSWORD);
        String signature = signed.valueOf("Signature");

        CliResult valid = verify("Signed text", signature, keys);
        CliResult altered = verify("Altered text", signature, keys);

        assertThat(valid.exitCode()).isZero();
        assertThat(valid.out()).isEqualTo("The signature is valid");
        assertThat(altered.exitCode()).isEqualTo(1);
        assertThat(altered.out()).isEmpty();
        assertThat(altered.err()).isEqualTo("The signature is not valid");
    }

    @Test
    void invalidBase64IsAUsageError() {
        CliResult result = verify("Text", "not Base64!", TestKeys.generate(directory, "ED25519"));

        assertThat(result.exitCode()).isEqualTo(2);
        assertThat(result.err()).startsWith("--signature is not valid Base64");
    }

    private static CliResult verify(String text, String signature, TestKeys keys) {
        return CliResult.run(
                "crypto", "verify", "--text", text, "--signature", signature, "--public-key", keys.publicKey());
    }
}
