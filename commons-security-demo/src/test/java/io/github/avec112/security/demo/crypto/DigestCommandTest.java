package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The expected values are the published test vectors for "abc". */
class DigestCommandTest {

    @TempDir
    Path directory;

    @Test
    void usesSha512256AndHexByDefault() {
        CliResult result = CliResult.run("crypto", "digest", "--text", "abc");

        assertThat(result.valueOf("Digest"))
                .isEqualToIgnoringCase("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    }

    @Test
    void usesTheGivenAlgorithmAndFormat() {
        CliResult result =
                CliResult.run("crypto", "digest", "--text", "abc", "--algorithm", "sha_256", "--format", "base64");

        assertThat(result.valueOf("Digest")).isEqualTo("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
    }

    @Test
    void digestsAFile() throws Exception {
        Path file = Files.writeString(directory.resolve("abc.txt"), "abc");

        CliResult result = CliResult.run("crypto", "digest", "--in", file.toString());

        assertThat(result.valueOf("Digest"))
                .isEqualTo("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23");
    }
}
