package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AesKeyFileTest {

    @TempDir
    Path directory;

    private String keyFile;

    @BeforeEach
    void generateKey() {
        keyFile = directory.resolve("aes.key").toString();
        CliResult result = CliResult.run("crypto", "secret-keygen", "--out", keyFile);
        assertThat(result.exitCode()).as(result.err()).isZero();
        assertThat(result.err()).contains("not encrypted");
    }

    @Test
    void decryptsTextWithTheKey() {
        CliResult encrypted = CliResult.run("crypto", "aes-encrypt", "--text", "Secret", "--key-file", keyFile);
        String cipher = encrypted.valueOf("Encrypted");

        CliResult decrypted = CliResult.run("crypto", "aes-decrypt", "--cipher", cipher, "--key-file", keyFile);

        assertThat(cipher).startsWith("v1.key.");
        assertThat(decrypted.valueOf("Decrypted")).isEqualTo("Secret");
    }

    @Test
    void decryptsAFileWithTheKey() throws Exception {
        Path original = Files.writeString(directory.resolve("original.txt"), "Secret");
        String encrypted = directory.resolve("encrypted").toString();
        Path decrypted = directory.resolve("decrypted.txt");

        CliResult.run("crypto", "aes-encrypt", "--in", original.toString(), "--out", encrypted, "--key-file", keyFile);
        CliResult.run("crypto", "aes-decrypt", "--in", encrypted, "--out", decrypted.toString(), "--key-file", keyFile);

        assertThat(decrypted).hasContent("Secret");
    }

    @Test
    void requiresTheSameAssociatedData() {
        String cipher = CliResult.run(
                        "crypto",
                        "aes-encrypt",
                        "--text",
                        "Secret",
                        "--key-file",
                        keyFile,
                        "--associated-data",
                        "user:alice")
                .valueOf("Encrypted");

        CliResult right = decrypt(cipher, "user:alice");
        CliResult wrong = decrypt(cipher, "user:bob");

        assertThat(right.valueOf("Decrypted")).isEqualTo("Secret");
        assertThat(wrong.exitCode()).isEqualTo(1);
    }

    @Test
    void requiresEitherPasswordOrKey() {
        assertThat(CliResult.run("crypto", "aes-encrypt", "--text", "Secret").exitCode())
                .isEqualTo(2);
        assertThat(CliResult.run("crypto", "aes-encrypt", "--text", "a", "--password", "b", "--key-file", keyFile)
                        .exitCode())
                .isEqualTo(2);
    }

    @Test
    void doesNotOverwriteAnExistingKey() {
        CliResult result = CliResult.run("crypto", "secret-keygen", "--out", keyFile);

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.err()).contains("already exists");
    }

    private CliResult decrypt(String cipher, String associatedData) {
        return CliResult.run(
                "crypto",
                "aes-decrypt",
                "--cipher",
                cipher,
                "--key-file",
                keyFile,
                "--associated-data",
                associatedData);
    }
}
