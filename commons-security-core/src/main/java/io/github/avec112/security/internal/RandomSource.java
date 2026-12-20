package io.github.avec112.security.internal;

import java.security.SecureRandom;

/** The source of all random values in the library. */
public final class RandomSource {

    // Secure enough for keys. getInstanceStrong() is not better for this, and can block
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private RandomSource() {}

    /**
     * Returns the shared instance, which is safe to use from several threads.
     *
     * @return the instance
     */
    public static SecureRandom get() {
        return SECURE_RANDOM;
    }
}
