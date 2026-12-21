package io.github.avec112.security.crypto.password;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import io.github.avec112.security.crypto.domain.Password;
import java.time.Duration;
import java.util.Base64;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder;

/** The cost is read from the hash, so a manipulated one must not use all the memory or keep the CPU busy. */
class HashLimitsTest {

    private static final Password PASSWORD = new Password("Password123!");
    private static final String SALT_AND_HASH = "$" + base64(16) + "$" + base64(32);
    private static final String BCRYPT_SALT_AND_HASH = "$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK";

    @ParameterizedTest
    @ValueSource(
            strings = {
                "m=2097153,t=1,p=1", // above 2 GiB
                "m=2097152,t=3,p=1", // above 4 GiB in total
                "m=1048576,t=5,p=1",
                "m=1024,t=4097,p=1",
                "m=8,t=2147483647,p=1",
                "m=2147483647,t=2147483647,p=1",
                "m=19456,t=2,p=256",
                "m=8,t=3000,p=255", // uses 8 KiB for each lane, whatever m is
                "m=0,t=2,p=1",
                "m=19456,t=0,p=1",
                "m=19456,t=2,p=0",
                "m=-1,t=2,p=1"
            })
    void argon2OutsideTheLimitsIsDamaged(String parameters) {
        assertDamaged("{argon2}$argon2id$v=19$" + parameters + SALT_AND_HASH);
    }

    /** Only reads the parameters, since matching takes seconds and needs up to 2 GiB. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "m=2097152,t=1,p=4", // the first choice of RFC 9106
                "m=2097152,t=2,p=4",
                "m=1048576,t=4,p=1", // OPSLIMIT_SENSITIVE and MEMLIMIT_SENSITIVE of libsodium
                "m=65536,t=3,p=4",
                "m=1024,t=4096,p=1",
                "m=19456,t=2,p=255",
                "m=1,t=1,p=1"
            })
    void argon2WithinTheLimitsIsAccepted(String parameters) {
        assertAccepted("{argon2}$argon2id$v=19$" + parameters + SALT_AND_HASH);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {"$argon2id$v=18$m=19456,t=2,p=1", "$argon2x$v=19$m=19456,t=2,p=1", "$argon2id$v=19$m=19456"})
    void otherArgon2FormatsAreDamaged(String start) {
        assertDamaged("{argon2}" + start + SALT_AND_HASH);
    }

    @Test
    void argon2WithTooShortHashIsDamaged() {
        String start = "{argon2}$argon2id$v=19$m=19456,t=2,p=1$" + base64(16) + "$";

        assertDamaged(start + base64(3));
        assertAccepted(start + base64(4));
    }

    /** The parameters are log2(N), r and p, with two hex digits for each of the last two. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "150901", // above 2 GiB: N=2^21, r=9
                "140805", // above 4 GiB in total: N=2^20, r=8, p=5
                "1f0801",
                "ffff0801",
                "00801",
                "100001",
                "100800",
                "100101" // r=1 needs N below 2^16
            })
    void scryptOutsideTheLimitsIsDamaged(String parameters) {
        assertDamaged("{scrypt}$" + parameters + SALT_AND_HASH);
    }

    @ParameterizedTest
    @ValueSource(strings = {"110801", "140804", "150802", "e0801", "e0805", "f0101", "10101"})
    void scryptWithinTheLimitsIsAccepted(String parameters) {
        assertAccepted("{scrypt}$" + parameters + SALT_AND_HASH);
    }

    @Test
    void scryptWithInvalidBase64IsDamaged() {
        assertDamaged("{scrypt}$100801$not_base64$" + base64(32));
        assertDamaged("{scrypt}$100801$" + base64(16) + "$not_base64");
    }

    @ParameterizedTest
    @ValueSource(strings = {"00", "03", "18", "31", "99"})
    void bcryptOutsideTheLimitsIsDamaged(String cost) {
        assertDamaged("{bcrypt}$2a$" + cost + BCRYPT_SALT_AND_HASH);
    }

    @ParameterizedTest
    @ValueSource(strings = {"$2a$04", "$2$10", "$2b$14", "$2y$17"})
    void bcryptWithinTheLimitsIsAccepted(String start) {
        assertAccepted("{bcrypt}" + start + BCRYPT_SALT_AND_HASH);
    }

    @Test
    void hashesWithOtherParametersThanTheDefaultStillMatch() {
        String password = PASSWORD.getValue();

        assertMatches("{argon2}" + new Argon2PasswordEncoder(16, 32, 4, 65536, 3).encode(password));
        assertMatches("{scrypt}" + new SCryptPasswordEncoder(16384, 8, 5, 32, 16).encode(password));
        assertMatches("{bcrypt}" + new BCryptPasswordEncoder(4).encode(password));
    }

    // ========== needsUpgrade for Argon2 ==========

    @ParameterizedTest
    @CsvSource({
        "id, 19, 19456, 2, 16, 32, false",
        "id, 19, 65536, 3, 32, 64, false",
        "d, 19, 19456, 2, 16, 32, true",
        "i, 19, 19456, 2, 16, 32, true",
        "id, 16, 19456, 2, 16, 32, true",
        "id, 19, 19455, 2, 16, 32, true",
        "id, 19, 19456, 1, 16, 32, true",
        "id, 19, 19456, 2, 15, 32, true",
        "id, 19, 19456, 2, 16, 31, true",
        "id, 19, 47104, 1, 16, 32, true" // documented: each value is compared by itself
    })
    void weakerArgon2NeedsUpgrade(
            String variant, int version, int memory, int iterations, int saltBytes, int hashBytes, boolean expected) {
        String encoded = argon2(variant, version, memory, iterations, saltBytes, hashBytes);

        assertThat(PasswordEncoderUtil.matches(PASSWORD, encoded)).isTrue();
        assertThat(PasswordEncoderUtil.needsUpgrade(encoded)).isEqualTo(expected);
        assertThat(PasswordEncoderUtil.needsUpgrade(PasswordEncoderUtil.upgradePassword(PASSWORD, encoded)))
                .isFalse();
    }

    private static String argon2(
            String variant, int version, int memory, int iterations, int saltBytes, int hashBytes) {
        int type =
                switch (variant) {
                    case "d" -> Argon2Parameters.ARGON2_d;
                    case "i" -> Argon2Parameters.ARGON2_i;
                    default -> Argon2Parameters.ARGON2_id;
                };
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(new Argon2Parameters.Builder(type)
                .withVersion(version)
                .withMemoryAsKB(memory)
                .withIterations(iterations)
                .withParallelism(1)
                .withSalt(new byte[saltBytes])
                .build());
        byte[] hash = new byte[hashBytes];
        generator.generateBytes(PASSWORD.getValue().toCharArray(), hash);
        return "{argon2}$argon2" + variant + "$v=" + version + "$m=" + memory + ",t=" + iterations + ",p=1$"
                + base64(saltBytes) + "$" + Base64.getEncoder().withoutPadding().encodeToString(hash);
    }

    private static String base64(int length) {
        return Base64.getEncoder().encodeToString(new byte[length]);
    }

    private static void assertDamaged(String encoded) {
        // Without the limits, some of these would run for hours
        assertTimeoutPreemptively(
                Duration.ofSeconds(10),
                () -> assertThat(PasswordEncoderUtil.matches(PASSWORD, encoded)).isFalse());
        assertThatThrownBy(() -> PasswordEncoderUtil.needsUpgrade(encoded))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageStartingWith("The encoded password is damaged");
    }

    private static void assertAccepted(String encoded) {
        PasswordEncoderUtil.needsUpgrade(encoded); // gives an exception for a damaged hash
    }

    private static void assertMatches(String encoded) {
        assertThat(PasswordEncoderUtil.matches(PASSWORD, encoded)).isTrue();
        assertThat(PasswordEncoderUtil.matches(new Password("wrong"), encoded)).isFalse();
    }
}
