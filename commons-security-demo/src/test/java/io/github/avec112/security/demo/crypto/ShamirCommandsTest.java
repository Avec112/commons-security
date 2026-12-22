package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ShamirCommandsTest {

    @TempDir
    Path directory;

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

    @Test
    void splitsAndRecreatesAFile() throws Exception {
        byte[] data = {0, -1, 127};
        Path file = Files.write(directory.resolve("secret.key"), data);
        Path recreated = directory.resolve("recreated.key");

        CliResult split = CliResult.run(
                "crypto", "shamir", "split", "--in", file.toString(), "--shares", "3", "--threshold", "2");
        List<String> shares = split.out().lines().toList();
        CliResult.run("crypto", "shamir", "combine", shares.get(2), shares.get(0), "--out", recreated.toString());

        assertThat(recreated).hasBinaryContent(data);
    }

    @Test
    void combinesEncryptedSharesWithTheirRecoveryCodes() {
        List<String[]> codesAndShares = CliResult.run(
                        "crypto",
                        "shamir",
                        "split",
                        "--secret",
                        "My secret",
                        "--shares",
                        "5",
                        "--threshold",
                        "3",
                        "--recovery-codes")
                .out()
                .lines()
                .map(line -> line.split(" "))
                .toList();
        assertThat(codesAndShares).hasSize(5);
        String[] first = codesAndShares.get(0);
        String[] third = codesAndShares.get(2);
        String[] fourth = codesAndShares.get(3);

        CliResult combined = CliResult.run(
                "crypto",
                "shamir",
                "combine",
                fourth[1],
                first[1],
                third[1],
                "--recovery-code",
                fourth[0].toLowerCase(Locale.ROOT),
                "--recovery-code",
                first[0].replace("-", ""),
                "--recovery-code",
                third[0]);
        CliResult swapped = CliResult.run(
                "crypto",
                "shamir",
                "combine",
                first[1],
                third[1],
                "--recovery-code",
                third[0],
                "--recovery-code",
                first[0]);
        CliResult oneCode =
                CliResult.run("crypto", "shamir", "combine", first[1], third[1], "--recovery-code", first[0]);

        assertThat(combined.valueOf("Secret")).isEqualTo("My secret");
        assertThat(swapped.exitCode()).isEqualTo(1);
        assertThat(oneCode.err()).contains("one recovery code for each share");
    }

    @Test
    void printsTheSetAndTheNumber() {
        List<String> shares = CliResult.run(
                        "crypto", "shamir", "split", "--secret", "My secret", "--shares", "5", "--threshold", "3")
                .out()
                .lines()
                .toList();

        CliResult second = CliResult.run("crypto", "shamir", "info", shares.get(1));
        CliResult fifth = CliResult.run("crypto", "shamir", "info", shares.get(4));

        assertThat(second.valueOf("Share")).isEqualTo("2");
        assertThat(second.valueOf("Needed")).isEqualTo("3");
        assertThat(second.valueOf("Set")).matches("[0-9A-F]{4}-[0-9A-F]{4}").isEqualTo(fifth.valueOf("Set"));
        assertThat(CliResult.run("crypto", "shamir", "info", "invalid").exitCode())
                .isEqualTo(1);
    }
}
