package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PqCommandsTest {

    @TempDir
    Path directory;

    @Test
    void decryptsWhatWasEncrypted() {
        TestKeys keys = TestKeys.generate(directory, "x_wing");
        CliResult encrypted =
                CliResult.run("crypto", "pq-encrypt", "--text", "Secret", "--public-key", keys.publicKey());

        CliResult decrypted = CliResult.run(
                "crypto",
                "pq-decrypt",
                "--cipher",
                encrypted.valueOf("Encrypted"),
                "--private-key",
                keys.privateKey(),
                "--password",
                TestKeys.PASSWORD);

        assertThat(decrypted.valueOf("Decrypted")).isEqualTo("Secret");
    }
}
