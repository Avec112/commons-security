package io.github.avec112.security.crypto.random;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.internal.RandomSource;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

class RandomUtilTest {

    /** The strong variant can block, for example on Linux, where it reads /dev/random. */
    @Test
    void usesTheDefaultAlgorithmOfThePlatform() {
        assertThat(RandomSource.get().getAlgorithm()).isEqualTo(new SecureRandom().getAlgorithm());
    }

    @Test
    void randomHexHasTwoCharactersForEachByte() {
        assertThat(RandomUtil.randomHex(32)).matches("[0-9a-f]{64}");
    }

    @Test
    void randomHexIsDifferentEachTime() {
        assertThat(RandomUtil.randomHex(32)).isNotEqualTo(RandomUtil.randomHex(32));
    }

    @Test
    void sizeCanBeZeroButNotNegative() {
        assertThat(RandomUtil.randomBytes(0)).isEmpty();
        assertThat(RandomUtil.randomHex(0)).isEmpty();
        assertThatThrownBy(() -> RandomUtil.randomBytes(-1)).isInstanceOf(IllegalArgumentException.class);
    }
}
