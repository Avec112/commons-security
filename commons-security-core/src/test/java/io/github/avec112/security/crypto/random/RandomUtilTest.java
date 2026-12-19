package io.github.avec112.security.crypto.random;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class RandomUtilTest {

    @Test
    void randomHexHasTwoCharactersForEachByte() {
        assertThat(RandomUtil.randomHex(32)).matches("[0-9a-f]{64}");
    }

    @Test
    void randomHexIsDifferentEachTime() {
        assertThat(RandomUtil.randomHex(32)).isNotEqualTo(RandomUtil.randomHex(32));
    }
}
