package io.github.avec112.security.crypto.password;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.PasswordTooLongException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder;

/** A damaged hash is a wrong password when matching, and an error when it is upgraded. It is never in a message. */
class DamagedPasswordHashTest {

    private static final Password PASSWORD = new Password("Password123!");
    private static final String DAMAGE = "secret-looking-garbage";

    @ParameterizedTest
    @EnumSource(PasswordEncoderType.class)
    void damagedHashDoesNotMatch(PasswordEncoderType type) {
        String damaged = "{" + type.id() + "}" + DAMAGE;

        assertThat(PasswordEncoderUtil.matches(PASSWORD, damaged)).isFalse();
        assertThat(CryptoUtil.matchesPassword(PASSWORD, damaged)).isFalse();
    }

    @ParameterizedTest
    @EnumSource(PasswordEncoderType.class)
    void damagedHashIsNotUpgraded(PasswordEncoderType type) {
        String damaged = "{" + type.id() + "}" + DAMAGE;

        for (PasswordEncoderType target : PasswordEncoderType.values()) {
            assertThatThrownBy(() -> PasswordEncoderUtil.needsUpgrade(damaged, target))
                    .isInstanceOf(IllegalArgumentException.class)
                    .message()
                    .doesNotContain(DAMAGE);
        }
        assertThatThrownBy(() -> CryptoUtil.needsPasswordUpgrade(damaged))
                .isInstanceOf(IllegalArgumentException.class)
                .message()
                .doesNotContain(DAMAGE);
        assertThatThrownBy(() -> CryptoUtil.upgradePassword(PASSWORD, damaged))
                .isInstanceOf(IllegalArgumentException.class)
                .message()
                .doesNotContain(DAMAGE);
    }

    /** The hashes made by the library are still accepted. */
    @ParameterizedTest
    @EnumSource(PasswordEncoderType.class)
    void validHashesAreAccepted(PasswordEncoderType type) {
        String encoded = PasswordEncoderUtil.encode(PASSWORD, type);

        assertThat(PasswordEncoderUtil.matches(PASSWORD, encoded)).isTrue();
        assertThat(PasswordEncoderUtil.needsUpgrade(encoded, type)).isFalse();
        assertThat(PasswordEncoderUtil.needsUpgrade(encoded, PasswordEncoderType.ARGON2))
                .isEqualTo(type != PasswordEncoderType.ARGON2);
    }

    /** The encoders only accept lower case, so the prefix is not read in any other case. */
    @ParameterizedTest
    @ValueSource(strings = {"{ARGON2}", "{Bcrypt}"})
    void prefixMustBeLowerCase(String prefix) {
        String encoded = PasswordEncoderUtil.encode(PASSWORD).replace("{argon2}", prefix);

        assertThatThrownBy(() -> PasswordEncoderUtil.getPasswordEncoderType(encoded))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> PasswordEncoderUtil.matches(PASSWORD, encoded))
                .isInstanceOf(IllegalArgumentException.class);
    }

    /** Documented: BCrypt only uses the first 72 bytes. */
    @Test
    void bcryptOnlyUsesTheFirst72Bytes() {
        String bcrypt = PasswordEncoderUtil.encode(new Password("a".repeat(72)), PasswordEncoderType.BCRYPT);

        assertThat(PasswordEncoderUtil.matches(new Password("a".repeat(72) + "b"), bcrypt))
                .isTrue();
        assertThatThrownBy(() -> PasswordEncoderUtil.encode(new Password("a".repeat(73)), PasswordEncoderType.BCRYPT))
                .isInstanceOf(PasswordTooLongException.class);
    }

    /** The bytes after the first 72 are not checked, and must not become a part of the new password. */
    @ParameterizedTest
    @EnumSource(PasswordEncoderType.class)
    void upgradeFromBcryptRejectsPasswordThatItCannotConfirm(PasswordEncoderType target) {
        String bcrypt = PasswordEncoderUtil.encode(new Password("a".repeat(72)), PasswordEncoderType.BCRYPT);
        Password longer = new Password("a".repeat(72) + "b");

        assertThatThrownBy(() -> PasswordEncoderUtil.upgradePassword(longer, bcrypt, target))
                .isInstanceOf(PasswordTooLongException.class)
                .message()
                .doesNotContain(longer.getValue());
        assertThatThrownBy(() -> CryptoUtil.upgradePassword(longer, bcrypt))
                .isInstanceOf(PasswordTooLongException.class);
    }

    @Test
    void upgradeFromBcryptAcceptsPasswordOf72Bytes() {
        Password password = new Password("a".repeat(72));
        String bcrypt = PasswordEncoderUtil.encode(password, PasswordEncoderType.BCRYPT);

        String upgraded = PasswordEncoderUtil.upgradePassword(password, bcrypt);

        assertThat(PasswordEncoderUtil.matches(password, upgraded)).isTrue();
    }

    /** An application that keeps the old hash for a too long password must not do so for a wrong one. */
    @Test
    void wrongPasswordIsNotReportedAsTooLong() {
        String bcrypt = PasswordEncoderUtil.encode(PASSWORD, PasswordEncoderType.BCRYPT);

        assertThatThrownBy(() -> PasswordEncoderUtil.upgradePassword(new Password("b".repeat(73)), bcrypt))
                .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    /** Only BCrypt has the limit. */
    @Test
    void longPasswordIsUpgradedFromOtherTypes() {
        Password password = new Password("a".repeat(73));
        String scrypt = PasswordEncoderUtil.encode(password, PasswordEncoderType.SCRYPT);

        assertThat(PasswordEncoderUtil.matches(password, PasswordEncoderUtil.upgradePassword(password, scrypt)))
                .isTrue();
        assertThatThrownBy(() -> PasswordEncoderUtil.upgradePassword(password, scrypt, PasswordEncoderType.BCRYPT))
                .isInstanceOf(PasswordTooLongException.class);
    }

    /** Documented: the limit is in bytes. Each character is 3 bytes, so 24 of them are 72, and 25 are 75. */
    @Test
    void bcryptLimitIsInBytes() {
        String bcrypt = PasswordEncoderUtil.encode(new Password("€".repeat(24)), PasswordEncoderType.BCRYPT);
        Password longer = new Password("€".repeat(25));

        assertThatThrownBy(() -> PasswordEncoderUtil.encode(longer, PasswordEncoderType.BCRYPT))
                .isInstanceOf(PasswordTooLongException.class);
        assertThatThrownBy(() -> PasswordEncoderUtil.upgradePassword(longer, bcrypt))
                .isInstanceOf(PasswordTooLongException.class);
    }

    /** N was 2^16 up to 0.11.0. The first part of the hash is log2(N), r and p in hex. */
    @Test
    void scryptHashFromBeforeTheCostWasRaisedNeedsUpgrade() {
        String old = "{scrypt}"
                + SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8().encode(PASSWORD.getValue());
        assertThat(old).startsWith("{scrypt}$100801$");

        assertThat(PasswordEncoderUtil.matches(PASSWORD, old)).isTrue();
        assertThat(PasswordEncoderUtil.needsUpgrade(old, PasswordEncoderType.SCRYPT))
                .isTrue();

        String upgraded = PasswordEncoderUtil.upgradePassword(PASSWORD, old, PasswordEncoderType.SCRYPT);
        assertThat(upgraded).startsWith("{scrypt}$110801$");
        assertThat(PasswordEncoderUtil.matches(PASSWORD, upgraded)).isTrue();
        assertThat(PasswordEncoderUtil.needsUpgrade(upgraded, PasswordEncoderType.SCRYPT))
                .isFalse();
    }
}
