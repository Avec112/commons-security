package io.github.avec112.security.crypto.shamir;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Secrets that are not text, such as keys. */
class ShamirBytesTest {

    @Test
    void recreatesBytesThatAreNotText() {
        byte[] secret = {0, -1, -128, 127, (byte) 0xC3, 0};

        Shares shares = CryptoUtil.splitSecret(secret, 5, 3);

        assertThat(CryptoUtil.combineSharesToBytes(shares.get(4), shares.get(0), shares.get(2)))
                .isEqualTo(secret);
    }

    /** The library adds 64 bytes, so the first length is exactly one block of 32 KiB. */
    @ParameterizedTest
    @ValueSource(ints = {32_704, 32_705, 200_000})
    void recreatesLongSecrets(int length) {
        byte[] secret = new byte[length];
        new Random(length).nextBytes(secret);

        Shares shares = CryptoUtil.splitSecret(secret, 3, 2);

        assertThat(CryptoUtil.combineSharesToBytes(shares.get(2), shares.get(0)))
                .isEqualTo(secret);
    }

    @Test
    void hasTheSameFormatAsText() {
        Shares shares = Shamir.splitSecret(new Secret("æøå"), 2, 2);

        assertThat(new String(
                        Shamir.combineSharesToBytes(shares.get(0), shares.get(1)),
                        java.nio.charset.StandardCharsets.UTF_8))
                .isEqualTo("æøå");
    }

    @Test
    void emptySecretIsRejected() {
        assertThatThrownBy(() -> Shamir.splitSecret(new byte[0], 3, 2)).isInstanceOf(IllegalArgumentException.class);
    }
}
