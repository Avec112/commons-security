package io.github.avec112.security.crypto.random;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.internal.RandomSource;
import java.security.SecureRandom;
import java.security.Security;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RandomUtilTest {

    private static final int BLOCK = 32 * 1024; // the most BouncyCastle gives in one request

    /**
     * The strong variant can block, for example on Linux, where it reads /dev/random. BouncyCastle has two generators, and
     * which of them is the default can vary.
     */
    @Test
    void usesTheDefaultAlgorithmOfThePlatform() {
        boolean bouncyCastleFirst = Security.getProviders()[0].getName().equals("BC");

        assertThat(RandomSource.get().getAlgorithm())
                .isEqualTo(bouncyCastleFirst ? "DEFAULT" : new SecureRandom().getAlgorithm());
    }

    @ParameterizedTest
    @ValueSource(ints = {BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK, 2 * BLOCK + 1, 1024 * 1024})
    void fillsArraysOfAnySize(int size) {
        int lastByte = 0;
        for (int i = 0; i < 20; i++) { // one random byte is often zero, but not 20 in a row
            byte[] bytes = RandomUtil.randomBytes(size);
            assertThat(bytes).hasSize(size);
            lastByte |= bytes[size - 1];
        }

        assertThat(lastByte).isNotZero();
    }

    @Test
    void blocksAreDifferent() {
        byte[] bytes = RandomUtil.randomBytes(2 * BLOCK);

        assertThat(Arrays.copyOf(bytes, BLOCK)).isNotEqualTo(Arrays.copyOfRange(bytes, BLOCK, 2 * BLOCK));
    }

    @Test
    void randomHexCanBeLongerThanOneBlock() {
        assertThat(RandomUtil.randomHex(BLOCK + 1)).hasSize(2 * (BLOCK + 1));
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
