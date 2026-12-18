package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.util.List;
import org.junit.jupiter.api.Test;

class ShamirCommandsTest {

    @Test
    void combinesAnyThreeOfFiveShares() {
        CliResult split = CliResult.run(
                "crypto", "shamir", "split", "--secret", "My secret", "--shares", "5", "--threshold", "3");
        List<String> shares = split.out().lines().toList();
        assertThat(shares).hasSize(5);

        CliResult combined = CliResult.run("crypto", "shamir", "combine", shares.get(4), shares.get(0), shares.get(2));

        assertThat(combined.valueOf("Secret")).isEqualTo("My secret");
    }

    @Test
    void rejectsAnInvalidShare() {
        CliResult result = CliResult.run("crypto", "shamir", "combine", "invalid1", "invalid2");

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.err()).contains("Invalid share format");
    }

    @Test
    void rejectsTooFewShares() {
        CliResult split = CliResult.run(
                "crypto", "shamir", "split", "--secret", "My secret", "--shares", "5", "--threshold", "3");
        List<String> shares = split.out().lines().toList();

        CliResult result = CliResult.run("crypto", "shamir", "combine", shares.get(4), shares.get(0));

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.err()).contains("At least 3 different shares are needed");
    }
}
