package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import org.junit.jupiter.api.Test;

class PasswordCommandsTest {

    @Test
    void encodesWithArgon2ByDefault() {
        CliResult result = CliResult.run("crypto", "password", "encode", "--password", "pass");

        assertThat(result.valueOf("Encoded")).startsWith("{argon2}");
    }

    @Test
    void matchesOnlyTheEncodedPassword() {
        String encoded = encode("bcrypt");

        CliResult right = CliResult.run("crypto", "password", "matches", "--password", "pass", "--encoded", encoded);
        CliResult wrong = CliResult.run("crypto", "password", "matches", "--password", "wrong", "--encoded", encoded);

        assertThat(right.exitCode()).isZero();
        assertThat(right.out()).isEqualTo("The password matches");
        assertThat(wrong.exitCode()).isEqualTo(1);
        assertThat(wrong.out()).isEqualTo("The password does NOT match");
    }

    @Test
    void upgradesToArgon2() {
        String encoded = encode("bcrypt");

        CliResult result = CliResult.run("crypto", "password", "upgrade", "--password", "pass", "--encoded", encoded);

        String upgraded = result.valueOf("Encoded");
        assertThat(upgraded).startsWith("{argon2}");
        assertThat(CliResult.run("crypto", "password", "matches", "--password", "pass", "--encoded", upgraded)
                        .exitCode())
                .isZero();
    }

    @Test
    void doesNotUpgradeWhenArgon2IsAlreadyUsed() {
        CliResult result =
                CliResult.run("crypto", "password", "upgrade", "--password", "pass", "--encoded", encode("argon2"));

        assertThat(result.exitCode()).isZero();
        assertThat(result.out()).isEqualTo("No upgrade needed");
    }

    /** BCrypt can only confirm the first 72 bytes, so the rest must not become a part of the new password. */
    @Test
    void doesNotUpgradePasswordThatBcryptCannotConfirm() {
        String password = "a".repeat(72);
        String encoded = CliResult.run("crypto", "password", "encode", "--password", password, "--type", "bcrypt")
                .valueOf("Encoded");

        CliResult result =
                CliResult.run("crypto", "password", "upgrade", "--password", password + "b", "--encoded", encoded);

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.out()).isEmpty();
        assertThat(result.err()).contains("72 bytes");
    }

    private static String encode(String type) {
        return CliResult.run("crypto", "password", "encode", "--password", "pass", "--type", type)
                .valueOf("Encoded");
    }
}
