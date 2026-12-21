package io.github.avec112.security.crypto.password;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.domain.Password;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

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
        Password original = new Password("a".repeat(72));
        String bcrypt = PasswordEncoderUtil.encode(original, PasswordEncoderType.BCRYPT);

        assertThat(PasswordEncoderUtil.matches(new Password("a".repeat(72) + "b"), bcrypt))
                .isTrue();
        assertThatThrownBy(() -> PasswordEncoderUtil.encode(new Password("a".repeat(73)), PasswordEncoderType.BCRYPT))
                .isInstanceOf(IllegalArgumentException.class);
    }

    /** Documented: the bytes after the first 72 are not checked, but become a part of the new password. */
    @Test
    void upgradeFromBcryptUsesTheWholePassword() {
        String bcrypt = PasswordEncoderUtil.encode(new Password("a".repeat(72)), PasswordEncoderType.BCRYPT);
        Password longer = new Password("a".repeat(72) + "b");

        String upgraded = PasswordEncoderUtil.upgradePassword(longer, bcrypt);

        assertThat(PasswordEncoderUtil.matches(longer, upgraded)).isTrue();
        assertThat(PasswordEncoderUtil.matches(new Password("a".repeat(72)), upgraded))
                .isFalse();
    }

    /** Documented: the limit is in bytes, and this is 75. */
    @Test
    void bcryptLimitIsInBytes() {
        Password password = new Password("€".repeat(25));

        assertThatThrownBy(() -> PasswordEncoderUtil.encode(password, PasswordEncoderType.BCRYPT))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
