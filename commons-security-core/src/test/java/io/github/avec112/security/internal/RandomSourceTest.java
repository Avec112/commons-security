package io.github.avec112.security.internal;

import static org.assertj.core.api.Assertions.assertThat;

import java.security.SecureRandom;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

class RandomSourceTest {

    /** Which of the two is the default when BouncyCastle is the first provider can depend on timing. */
    @Test
    void doesNotUseTheNonceGeneratorOfBouncyCastle() throws Exception {
        SecureRandom nonces = SecureRandom.getInstance("NONCEANDIV", new BouncyCastleProvider());

        SecureRandom random = RandomSource.forKeys(nonces);

        assertThat(random.getAlgorithm()).isEqualTo("DEFAULT");
        assertThat(random.getProvider()).isSameAs(nonces.getProvider());
    }

    @Test
    void keepsTheDefaultOfOtherProviders() throws Exception {
        SecureRandom random = SecureRandom.getInstance("SHA1PRNG", "SUN");

        assertThat(RandomSource.forKeys(random)).isSameAs(random);
    }
}
