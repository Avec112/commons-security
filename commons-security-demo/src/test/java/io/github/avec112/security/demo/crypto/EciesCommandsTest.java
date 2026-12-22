package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EciesCommandsTest {

    @TempDir
    Path directory;

    @Test
    void decryptsWhatWasEncrypted() {
        TestKeys keys = TestKeys.generate(directory, "ec");
        CliResult encrypted =
                CliResult.run("crypto", "ecies-encrypt", "--text", "Secret", "--public-key", keys.publicKey());

        CliResult decrypted = CliResult.run(
                "crypto",
                "ecies-decrypt",
                "--cipher",
                encrypted.valueOf("Encrypted"),
                "--private-key",
                keys.privateKey(),
                "--password",
                TestKeys.PASSWORD);

        assertThat(decrypted.valueOf("Decrypted")).isEqualTo("Secret");
    }

    @Test
    void requiresTheSameAssociatedData() {
        TestKeys keys = TestKeys.generate(directory, "ec");
        String cipher = CliResult.run(
                        "crypto",
                        "ecies-encrypt",
                        "--text",
                        "Secret",
                        "--public-key",
                        keys.publicKey(),
                        "--associated-data",
                        "user:alice")
                .valueOf("Encrypted");

        assertThat(decrypt(cipher, keys, "user:alice").valueOf("Decrypted")).isEqualTo("Secret");
        assertThat(decrypt(cipher, keys, "user:bob").exitCode()).isEqualTo(1);
    }

    private static CliResult decrypt(String cipher, TestKeys keys, String associatedData) {
        return CliResult.run(
                "crypto",
                "ecies-decrypt",
                "--cipher",
                cipher,
                "--private-key",
                keys.privateKey(),
                "--password",
                TestKeys.PASSWORD,
                "--associated-data",
                associatedData);
    }
}
