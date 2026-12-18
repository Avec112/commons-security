package io.github.avec112.security.crypto.password;

import static org.junit.jupiter.api.Assertions.*;

import io.github.avec112.security.crypto.domain.Password;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

@Execution(ExecutionMode.CONCURRENT)
class PasswordEncoderUtilTest {

    @ParameterizedTest
    @CsvSource({
        "Password, '{argon2}$argon2id$v=19$m=19456,t=2,p=1'",
        "Password, '{argon2}$argon2id$v=19$m=19456,t=2,p=1'",
        "Password123!, '{argon2}$argon2id$v=19$m=19456,t=2,p=1'"
    })
    void encode(Password password, String expectStartsWith) {
        final String encodedPassword = PasswordEncoderUtil.encode(password);
        assertTrue(encodedPassword.startsWith(expectStartsWith));
    }

    @ParameterizedTest
    @CsvSource({
        "Password, '{argon2}$argon2id$v=19$m=4096,t=3,p=1$iEPXeYeiXmsGyKAjnVWhYg$glRQEguo9ymG+EU2JSOz1DE40I5A94/EEDKwDQiDXnY'",
        "Password, '{argon2}$argon2id$v=19$m=4096,t=3,p=1$pfFmF3om+Z1BirJyLL2YVA$7Q5iYZA7GJRco1YCHBmeEIDQ2OJwoU/smDAuBKnrhYE'",
        "Password123!, '{argon2}$argon2id$v=19$m=4096,t=3,p=1$A4XnnF/0JEpSxG7MPKLZtg$S8q8gatvXDX7Ef/76V8VleFwMO3c7Tdo/mLOVtiecrQ'",
    })
    void matches(Password password, String encodedPassword) {
        assertTrue(PasswordEncoderUtil.matches(password, encodedPassword));
    }

    @ParameterizedTest
    @CsvSource({
        "Password",
        "Password",
        "Password123!",
    })
    void encodeAndMatches(Password password) {
        final String encodedPassword = PasswordEncoderUtil.encode(password);
        assertTrue(PasswordEncoderUtil.matches(password, encodedPassword));
    }

    @ParameterizedTest
    @CsvSource({
        //            "ARGON2, Password, '{ARGON2}$argon2id$v=19$m=4096,t=3,p=1'",
        //            "BCRYPT, Password, {BCRYPT}$2a$10$",
        //            "SCRYPT, Password, {SCRYPT}$e0801$",
        "PBKDF2, Password, {pbkdf2}"
    })
    void encodeWithPasswordEncoderType(String encoder, Password password, String expectStartsWith) {
        final String encodedPassword = PasswordEncoderUtil.encode(password, PasswordEncoderType.valueOf(encoder));
        assertTrue(encodedPassword.startsWith(expectStartsWith));
    }

    @ParameterizedTest
    @CsvSource({
        "Password, '{argon2}$argon2id$v=19$m=4096,t=3,p=1$fwWOqRq6rOaSHGzCEA1p7A$lpxeUs+74bvj+kZdRO4Mna/jerRp0NueMZMZGRc+k1c'",
        "Password, {bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK",
        "Password, {scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA=",
        "Password, {pbkdf2}3982ab2f19a3f8de63a110246301348fffc94c8fe96955771cdfd14ad41e3461946af959f92699bf31efc7cc4065592f"
    })
    void matches_shouldAutoDetectEncoderType(Password password, String encodedPassword) {
        assertTrue(PasswordEncoderUtil.matches(password, encodedPassword));
    }

    @ParameterizedTest
    @CsvSource({
        "WrongPassword, '{argon2}$argon2id$v=19$m=4096,t=3,p=1$fwWOqRq6rOaSHGzCEA1p7A$lpxeUs+74bvj+kZdRO4Mna/jerRp0NueMZMZGRc+k1c'",
        "WrongPassword, {bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK",
        "WrongPassword, {scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA=",
        "WrongPassword, {pbkdf2}3982ab2f19a3f8de63a110246301348fffc94c8fe96955771cdfd14ad41e3461946af959f92699bf31efc7cc4065592f"
    })
    void matches_shouldReturnFalseForWrongPassword(Password wrongPassword, String encodedPassword) {
        assertFalse(PasswordEncoderUtil.matches(wrongPassword, encodedPassword));
    }

    @ParameterizedTest
    @CsvSource({
        "WrongPassword, '{argon2}$argon2id$v=19$m=4096,t=3,p=1$iEPXeYeiXmsGyKAjnVWhYg$glRQEguo9ymG+EU2JSOz1DE40I5A94/EEDKwDQiDXnY'",
        "Password!, '{argon2}$argon2id$v=19$m=4096,t=3,p=1$pfFmF3om+Z1BirJyLL2YVA$7Q5iYZA7GJRco1YCHBmeEIDQ2OJwoU/smDAuBKnrhYE'",
        "Password123, '{argon2}$argon2id$v=19$m=4096,t=3,p=1$A4XnnF/0JEpSxG7MPKLZtg$S8q8gatvXDX7Ef/76V8VleFwMO3c7Tdo/mLOVtiecrQ'",
    })
    void matchesShouldReturnFalseForWrongPassword(Password wrongPassword, String encodedPassword) {
        assertFalse(PasswordEncoderUtil.matches(wrongPassword, encodedPassword));
    }

    @ParameterizedTest
    @EnumSource(PasswordEncoderType.class)
    void encodeAddsPrefixOfEncoderType(PasswordEncoderType encoderType) {
        String encodedPassword = PasswordEncoderUtil.encode(new Password("Password"), encoderType);

        assertTrue(encodedPassword.startsWith("{" + encoderType.id() + "}"));
        assertEquals(encoderType, PasswordEncoderUtil.getPasswordEncoderType(encodedPassword));
        assertTrue(PasswordEncoderUtil.matches(new Password("Password"), encodedPassword));
    }

    @ParameterizedTest
    @ValueSource(strings = {"{UNKNOWN}abcdef", "ARGON2$missingBraces", "$2a$10$noPrefix"})
    void invalidPrefixIsRejected(String encodedPassword) {
        assertThrows(IllegalArgumentException.class, () -> PasswordEncoderUtil.getPasswordEncoderType(encodedPassword));
        assertThrows(
                IllegalArgumentException.class,
                () -> PasswordEncoderUtil.matches(new Password("Password"), encodedPassword));
    }

    @ParameterizedTest
    @CsvSource({
        "'{argon2}$argon2id$v=19$m=4096,t=3,p=1$fwWOqRq6rOaSHGzCEA1p7A$lpxeUs+74bvj+kZdRO4Mna/jerRp0NueMZMZGRc+k1c', argon2",
        "{bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK, bcrypt",
        "{scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA=, scrypt",
        "{pbkdf2}3982ab2f19a3f8de63a110246301348fffc94c8fe96955771cdfd14ad41e3461946af959f92699bf31efc7cc4065592f, pbkdf2"
    })
    void getPasswordEncoderType(String encodedPassword, String expected) {
        assertEquals(
                expected,
                PasswordEncoderUtil.getPasswordEncoderType(encodedPassword).id());
    }

    @ParameterizedTest
    @CsvSource({
        "'{argon2}$argon2id$v=19$m=4096,t=3,p=1$fwWOqRq6rOaSHGzCEA1p7A$lpxeUs+74bvj+kZdRO4Mna/jerRp0NueMZMZGRc+k1c', argon2",
        "{bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK, bcrypt",
        "{scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA=, scrypt",
        "{pbkdf2}3982ab2f19a3f8de63a110246301348fffc94c8fe96955771cdfd14ad41e3461946af959f92699bf31efc7cc4065592f, pbkdf2"
    })
    void getPasswordEncoderTypeAsString(String encodedPassword, String expected) {
        assertEquals(expected, PasswordEncoderUtil.getPasswordEncoderTypeAsString(encodedPassword));
    }

    // ========== Password Upgrade Tests ==========

    @ParameterizedTest
    @CsvSource({
        "{bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK, true",
        "{scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA=, true",
        "{pbkdf2}3982ab2f19a3f8de63a110246301348fffc94c8fe96955771cdfd14ad41e3461946af959f92699bf31efc7cc4065592f, true",
        "'{argon2}$argon2id$v=19$m=4096,t=3,p=1$fwWOqRq6rOaSHGzCEA1p7A$lpxeUs+74bvj+kZdRO4Mna/jerRp0NueMZMZGRc+k1c', true"
    })
    void needsUpgrade_shouldDetectNonArgon2Passwords(String encodedPassword, boolean expectedNeedsUpgrade) {
        assertEquals(expectedNeedsUpgrade, PasswordEncoderUtil.needsUpgrade(encodedPassword));
    }

    @ParameterizedTest
    @CsvSource({
        "{bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK, ARGON2, true",
        "{bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK, BCRYPT, false",
        "{scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA=, SCRYPT, true",
        "'{argon2}$argon2id$v=19$m=4096,t=3,p=1$fwWOqRq6rOaSHGzCEA1p7A$lpxeUs+74bvj+kZdRO4Mna/jerRp0NueMZMZGRc+k1c', BCRYPT, true"
    })
    void needsUpgrade_withSpecificTargetType(String encodedPassword, String targetType, boolean expectedNeedsUpgrade) {
        assertEquals(
                expectedNeedsUpgrade,
                PasswordEncoderUtil.needsUpgrade(encodedPassword, PasswordEncoderType.valueOf(targetType)));
    }

    @ParameterizedTest
    @CsvSource({
        "Password, {bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK, ARGON2",
        "Password, {scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA=, ARGON2",
        "Password, {pbkdf2}3982ab2f19a3f8de63a110246301348fffc94c8fe96955771cdfd14ad41e3461946af959f92699bf31efc7cc4065592f, ARGON2"
    })
    void upgradePassword_shouldReEncodeWithTargetType(
            Password rawPassword, String oldEncodedPassword, String targetType) {
        String upgradedPassword = PasswordEncoderUtil.upgradePassword(
                rawPassword, oldEncodedPassword, PasswordEncoderType.valueOf(targetType));

        // Verify the upgraded password has the correct prefix
        assertTrue(upgradedPassword.startsWith("{" + targetType.toLowerCase() + "}"));

        // Verify the upgraded password matches the raw password
        assertTrue(PasswordEncoderUtil.matches(rawPassword, upgradedPassword));

        // Verify it's different from the old encoded password
        assertNotEquals(oldEncodedPassword, upgradedPassword);
    }

    @ParameterizedTest
    @CsvSource({
        "Password, {bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK",
        "Password, {scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA="
    })
    void upgradePassword_defaultToArgon2(Password rawPassword, String oldEncodedPassword) {
        String upgradedPassword = PasswordEncoderUtil.upgradePassword(rawPassword, oldEncodedPassword);

        // Verify the upgraded password has the argon2 prefix
        assertTrue(upgradedPassword.startsWith("{argon2}"));

        // Verify the upgraded password matches the raw password
        assertTrue(PasswordEncoderUtil.matches(rawPassword, upgradedPassword));
    }

    @ParameterizedTest
    @CsvSource({
        "WrongPassword, {bcrypt}$2a$10$1GP39z1I.C.JHX9Qn7AepezSCYYQ53eINFFlcfnKpkHDwNemmGLyK",
        "WrongPassword, {scrypt}$e0801$3WQIalromBXCD0qL+q1j1R0pWmyHMkO0NteGGDc+TEBaIG25JMUNtmLtH/aNcMO+xbD21pv1hrM1zX29MwJ2oQ==$vmfA1aDb6vFKVH7JfqYOjM9iVMa2STgqJqFgHbcyNoA="
    })
    void upgradePassword_shouldThrowIfPasswordDoesNotMatch(Password wrongPassword, String encodedPassword) {
        assertThrows(
                IllegalArgumentException.class,
                () -> PasswordEncoderUtil.upgradePassword(wrongPassword, encodedPassword));
    }

    @Test
    void getPasswordEncoderTypeDoesNotExposeInputInExceptionMessage() {
        String password = "MySecretPassword123!";

        IllegalArgumentException e = assertThrows(
                IllegalArgumentException.class, () -> PasswordEncoderUtil.getPasswordEncoderType(password));

        assertFalse(e.getMessage().contains(password), "Input must not be exposed");
    }

    @ParameterizedTest
    @EnumSource(PasswordEncoderType.class)
    void needsUpgrade_shouldAcceptCurrentParameters(PasswordEncoderType type) {
        assertFalse(PasswordEncoderUtil.needsUpgrade(PasswordEncoderUtil.encode(new Password("Password"), type), type));
    }

    @Test
    void needsUpgrade_shouldDetectTooLittleMemory() {
        String encoded = "{argon2}" + new Argon2PasswordEncoder(16, 32, 1, 16384, 2).encode("Password");

        assertTrue(PasswordEncoderUtil.matches(new Password("Password"), encoded));
        assertTrue(PasswordEncoderUtil.needsUpgrade(encoded));
    }

    /** A login form with an empty field must give a failed login, not an error. */
    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"", " "})
    void matches_shouldReturnFalseForBlankPassword(String blank) {
        String encoded = PasswordEncoderUtil.encode(new Password("Password"));

        assertFalse(PasswordEncoderUtil.matches(new Password(blank), encoded));
    }

    @ParameterizedTest
    @ValueSource(strings = {"{UNKNOWN}abcdef", "5f4dcc3b5aa765d61d8327deb882cf99"})
    void needsUpgrade_shouldRejectPasswordThatCannotBeUpgraded(String encodedPassword) {
        assertThrows(IllegalArgumentException.class, () -> PasswordEncoderUtil.needsUpgrade(encodedPassword));
    }
}
