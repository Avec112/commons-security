package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.demo.CliResult;
import java.nio.file.Path;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SignatureCommandsTest {

    @TempDir
    Path directory;

    @ParameterizedTest
    @EnumSource(KeyAlgorithm.class)
    void verifiesOnlyTheSignedText(KeyAlgorithm algorithm) {
        TestKeys keys = TestKeys.generate(directory, algorithm.name());
        CliResult signed = CliResult.run(
                "crypto",
                "sign",
                "--algorithm",
                algorithm.name(),
                "--text",
                "Signed text",
                "--private-key",
                keys.privateKey(),
                "--password",
                TestKeys.PASSWORD);
        String signature = signed.valueOf("Signature");

        CliResult valid = verify(algorithm, "Signed text", signature, keys);
        CliResult altered = verify(algorithm, "Altered text", signature, keys);

        assertThat(valid.exitCode()).isZero();
        assertThat(valid.out()).isEqualTo("The signature is valid");
        assertThat(altered.exitCode()).isEqualTo(1);
        assertThat(altered.out()).isEqualTo("The signature is NOT valid");
    }

    private static CliResult verify(KeyAlgorithm algorithm, String text, String signature, TestKeys keys) {
        return CliResult.run(
                "crypto",
                "verify",
                "--algorithm",
                algorithm.name(),
                "--text",
                text,
                "--signature",
                signature,
                "--public-key",
                keys.publicKey());
    }
}
