package io.github.avec112.security.crypto.shamir;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SecretSharingTest {

    /**
     * With a threshold of two, a single share must not rule out any value of the secret, so each byte of a share equals
     * the secret about once in 256. It never does if the polynomials are required to have a non-zero coefficient.
     */
    @Test
    void shareDoesNotRuleOutTheSecret() {
        byte[] secret = new byte[100_000];
        Arrays.fill(secret, (byte) 'A');

        byte[] share = SecretSharing.split(secret, 2, 2).get(1);

        int equal = 0;
        for (byte b : share) {
            if (b == 'A') {
                equal++;
            }
        }
        // 391 expected, with a standard deviation of 20
        assertThat(equal).isBetween(200, 600);
    }

    @Test
    void joinsEveryByteValueWithTheHighestIndexes() {
        byte[] secret = new byte[256];
        for (int i = 0; i < secret.length; i++) {
            secret[i] = (byte) i;
        }
        Map<Integer, byte[]> parts = new HashMap<>(SecretSharing.split(secret, 255, 5));
        parts.keySet().removeIf(index -> index <= 250);

        assertThat(parts).hasSize(5);
        assertThat(SecretSharing.join(parts)).isEqualTo(secret);
    }

    @Test
    void joinsWithAsManySharesAsPossible() {
        byte[] secret = {0, -1, 127, -128};

        assertThat(SecretSharing.join(SecretSharing.split(secret, 255, 255))).isEqualTo(secret);
    }

    /** The library splits 32768 bytes at a time. Until 0.12.0 it was 65534, the limit in BouncyCastle. */
    @ParameterizedTest
    @ValueSource(ints = {1, 32_768, 32_769, 65_534, 65_535, 65_536, 65_537, 131_069})
    void joinsSecretsOfAnyLength(int length) {
        byte[] secret = new byte[length];
        new Random(length).nextBytes(secret);
        Map<Integer, byte[]> parts = new HashMap<>(SecretSharing.split(secret, 5, 3));
        parts.keySet().removeAll(List.of(1, 4));

        assertThat(parts.values()).allSatisfy(part -> assertThat(part).hasSize(length));
        assertThat(SecretSharing.join(parts)).isEqualTo(secret);
    }

    @Test
    void rejectsMoreSharesThanTheFieldAllows() {
        assertThatThrownBy(() -> SecretSharing.split(new byte[1], 256, 2)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsPartsOfDifferentLengths() {
        Map<Integer, byte[]> parts = Map.of(1, new byte[2], 2, new byte[3]);

        assertThatThrownBy(() -> SecretSharing.join(parts)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsAnIndexOutsideTheField() {
        assertThatThrownBy(() -> SecretSharing.join(Map.of(0, new byte[1], 1, new byte[1])))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> SecretSharing.join(Map.of(1, new byte[1], 256, new byte[1])))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theThresholdIsFromTwoToTheNumberOfShares() {
        byte[] secret = {1, 2, 3};

        assertThat(SecretSharing.split(secret, 2, 2)).hasSize(2);
        assertThatThrownBy(() -> SecretSharing.split(secret, 2, 1))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The threshold must be at least 2");
        assertThatThrownBy(() -> SecretSharing.split(secret, 2, 3))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The number of shares cannot be lower than the threshold");
    }
}
