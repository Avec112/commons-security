package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class HybridCommandsTest {

    @TempDir
    Path directory;

    @Test
    void decryptsTheJsonFromEncryption() throws Exception {
        TestKeys keys = TestKeys.generate(directory, "rsa");
        String text = "Larger than an RSA key can encrypt directly. ".repeat(50).strip();
        Path json = encrypt(text, keys);

        CliResult decrypted = CliResult.run(
                "crypto",
                "hybrid-decrypt",
                "--in",
                json.toString(),
                "--private-key",
                keys.privateKey(),
                "--password",
                TestKeys.PASSWORD);

        assertThat(decrypted.valueOf("Decrypted")).isEqualTo(text);
    }

    @Test
    void requiresTheSameAssociatedData() throws Exception {
        TestKeys keys = TestKeys.generate(directory, "rsa");
        Path json = encrypt("Secret", keys, "--associated-data", "user:alice");

        assertThat(decrypt(json, keys, "user:alice").valueOf("Decrypted")).isEqualTo("Secret");
        assertThat(decrypt(json, keys, "user:bob").exitCode()).isEqualTo(1);
    }

    @Test
    void saysThatAnEncryptedPrivateKeyNeedsAPassword() throws Exception {
        TestKeys keys = TestKeys.generate(directory, "rsa");
        Path json = encrypt("Secret", keys);

        CliResult decrypted =
                CliResult.run("crypto", "hybrid-decrypt", "--in", json.toString(), "--private-key", keys.privateKey());

        assertThat(decrypted.exitCode()).isEqualTo(1);
        assertThat(decrypted.err()).contains("--password");
    }

    @Test
    void namesTheProblemWhenAFileIsMissing() {
        CliResult result = CliResult.run("crypto", "hybrid-encrypt", "--text", "Secret", "--public-key", "missing.pem");

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.err()).contains("NoSuchFile").contains("missing.pem");
    }

    private static CliResult decrypt(Path json, TestKeys keys, String associatedData) {
        return CliResult.run(
                "crypto",
                "hybrid-decrypt",
                "--in",
                json.toString(),
                "--private-key",
                keys.privateKey(),
                "--password",
                TestKeys.PASSWORD,
                "--associated-data",
                associatedData);
    }

    private Path encrypt(String text, TestKeys keys, String... options) throws Exception {
        String[] command = {"crypto", "hybrid-encrypt", "--text", text, "--public-key", keys.publicKey()};
        CliResult encrypted =
                CliResult.run(Stream.of(command, options).flatMap(Stream::of).toArray(String[]::new));
        return Files.writeString(directory.resolve("message.json"), encrypted.out());
    }
}
