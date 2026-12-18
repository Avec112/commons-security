package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;

class AesCommandsTest {

    @Test
    void decryptsWhatWasEncrypted() {
        CliResult encrypted = CliResult.run("crypto", "aes-encrypt", "--text", "Secret æøå", "--password", "pass");

        CliResult decrypted = CliResult.run(
                "crypto", "aes-decrypt", "--cipher", encrypted.valueOf("Encrypted"), "--password", "pass");

        assertThat(decrypted.exitCode()).isZero();
        assertThat(decrypted.valueOf("Decrypted")).isEqualTo("Secret æøå");
    }

    @Test
    @ResourceLock("java.lang.System.in")
    void asksForPasswordWhenTheOptionHasNoValue() {
        InputStream original = System.in;
        CliResult encrypted;
        try {
            System.setIn(new ByteArrayInputStream("typed\n".getBytes(StandardCharsets.UTF_8)));
            encrypted = CliResult.run("crypto", "aes-encrypt", "--text", "Secret", "--password");
        } finally {
            System.setIn(original);
        }

        CliResult decrypted = CliResult.run(
                "crypto", "aes-decrypt", "--cipher", encrypted.valueOf("Encrypted"), "--password", "typed");
        assertThat(decrypted.valueOf("Decrypted")).isEqualTo("Secret");
    }

    @Test
    void reportsWrongPasswordWithoutStackTrace() {
        CliResult encrypted = CliResult.run("crypto", "aes-encrypt", "--text", "Secret", "--password", "pass");

        CliResult decrypted = CliResult.run(
                "crypto", "aes-decrypt", "--cipher", encrypted.valueOf("Encrypted"), "--password", "wrong");

        assertThat(decrypted.exitCode()).isEqualTo(1);
        assertThat(decrypted.err()).isNotBlank().hasLineCount(1);
    }
}
