package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class HmacCommandsTest {

    @TempDir
    Path directory;

    @Test
    void verifiesOnlyTheSameText() {
        String keyFile = directory.resolve("hmac.key").toString();
        CliResult.run("crypto", "secret-keygen", "--type", "hmac", "--out", keyFile);
        String hmac = CliResult.run("crypto", "hmac", "--text", "Text", "--key-file", keyFile)
                .valueOf("HMAC");

        CliResult valid = verify("Text", hmac, keyFile);
        CliResult altered = verify("Altered", hmac, keyFile);

        assertThat(valid.exitCode()).isZero();
        assertThat(valid.out()).isEqualTo("The HMAC is valid");
        assertThat(altered.exitCode()).isEqualTo(1);
        assertThat(altered.out()).isEqualTo("The HMAC is NOT valid");
    }

    private static CliResult verify(String text, String hmac, String keyFile) {
        return CliResult.run("crypto", "hmac-verify", "--text", text, "--hmac", hmac, "--key-file", keyFile);
    }
}
