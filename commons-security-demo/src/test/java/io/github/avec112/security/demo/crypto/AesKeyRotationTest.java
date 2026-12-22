package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AesKeyRotationTest {

    @TempDir
    Path directory;

    private String oldKey;
    private String newKey;

    @BeforeEach
    void generateKeys() {
        oldKey = "2026=" + generate("old.key");
        newKey = "2027=" + generate("new.key");
    }

    @Test
    void decryptsTextFromBeforeTheRotation() {
        String cipher = CliResult.run("crypto", "aes-encrypt", "--text", "Secret", "--key", oldKey)
                .valueOf("Encrypted");

        CliResult decrypted =
                CliResult.run("crypto", "aes-decrypt", "--cipher", cipher, "--key", newKey, "--key", oldKey);

        assertThat(cipher).startsWith("v1.keyid.2026.");
        assertThat(decrypted.valueOf("Decrypted")).isEqualTo("Secret");
    }

    @Test
    void encryptsWithTheFirstKey() {
        String cipher = CliResult.run("crypto", "aes-encrypt", "--text", "Secret", "--key", newKey, "--key", oldKey)
                .valueOf("Encrypted");

        assertThat(cipher).startsWith("v1.keyid.2027.");
    }

    @Test
    void decryptsAFileFromBeforeTheRotation() throws Exception {
        Path original = Files.writeString(directory.resolve("original.txt"), "Secret");
        String encrypted = directory.resolve("encrypted").toString();
        Path decrypted = directory.resolve("decrypted.txt");

        CliResult.run("crypto", "aes-encrypt", "--in", original.toString(), "--out", encrypted, "--key", oldKey);
        CliResult.run(
                "crypto",
                "aes-decrypt",
                "--in",
                encrypted,
                "--out",
                decrypted.toString(),
                "--key",
                newKey,
                "--key",
                oldKey);

        assertThat(decrypted).hasContent("Secret");
    }

    @Test
    void printsTheKeyId() {
        String withId = CliResult.run("crypto", "aes-encrypt", "--text", "Secret", "--key", oldKey)
                .valueOf("Encrypted");
        String withoutId = CliResult.run(
                        "crypto", "aes-encrypt", "--text", "Secret", "--key-file", oldKey.replace("2026=", ""))
                .valueOf("Encrypted");

        assertThat(keyId(withId).valueOf("Key id")).isEqualTo("2026");
        assertThat(keyId(withoutId).out()).startsWith("No key id");
        assertThat(keyId("v1.256.AAAA").exitCode()).isEqualTo(1); // encrypted with a password
    }

    private static CliResult keyId(String cipher) {
        return CliResult.run("crypto", "aes-key-id", "--cipher", cipher);
    }

    @Test
    void failsWhenTheKeyIsGone() {
        String cipher = CliResult.run("crypto", "aes-encrypt", "--text", "Secret", "--key", oldKey)
                .valueOf("Encrypted");

        CliResult result = CliResult.run("crypto", "aes-decrypt", "--cipher", cipher, "--key", newKey);

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.err()).contains("2026");
    }

    private String generate(String name) {
        String file = directory.resolve(name).toString();
        assertThat(CliResult.run("crypto", "secret-keygen", "--out", file).exitCode())
                .isZero();
        return file;
    }
}
