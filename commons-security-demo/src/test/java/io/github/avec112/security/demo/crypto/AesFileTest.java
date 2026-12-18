package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AesFileTest {

    private static final byte[] DATA = {0, -1, 13, 10, -128, 127};

    @TempDir
    Path directory;

    @Test
    void usesTheGivenKeySize() {
        CliResult result =
                CliResult.run("crypto", "aes-encrypt", "--text", "Secret", "--password", "pass", "--key-size", "128");

        assertThat(result.valueOf("Encrypted")).startsWith("v1.128.");
    }

    @Test
    void decryptsAnEncryptedFile() throws Exception {
        Path original = Files.write(directory.resolve("original.bin"), DATA);
        Path encrypted = directory.resolve("encrypted.bin");
        Path decrypted = directory.resolve("decrypted.bin");

        CliResult encryption = run("aes-encrypt", original, encrypted);
        CliResult decryption = run("aes-decrypt", encrypted, decrypted);

        assertThat(encryption.exitCode()).as(encryption.err()).isZero();
        assertThat(decryption.exitCode()).as(decryption.err()).isZero();
        assertThat(Files.readAllBytes(encrypted)).isNotEqualTo(DATA);
        assertThat(decrypted).hasBinaryContent(DATA);
    }

    @Test
    void leavesNoFileWhenDecryptionFails() throws Exception {
        Path encrypted = Files.write(directory.resolve("encrypted.bin"), DATA);
        Path decrypted = directory.resolve("decrypted.bin");

        CliResult result = run("aes-decrypt", encrypted, decrypted);

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(decrypted).doesNotExist();
    }

    @Test
    void doesNotOverwriteAnExistingFile() throws Exception {
        Path original = Files.write(directory.resolve("original.bin"), DATA);

        CliResult result = run("aes-encrypt", original, original);

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.err()).contains("already exists");
        assertThat(original).hasBinaryContent(DATA);
    }

    @Test
    void requiresTextOrFile() {
        CliResult result = CliResult.run("crypto", "aes-encrypt", "--password", "pass");

        assertThat(result.exitCode()).isEqualTo(2);
    }

    private static CliResult run(String command, Path in, Path out) {
        return CliResult.run("crypto", command, "--in", in.toString(), "--out", out.toString(), "--password", "pass");
    }
}
