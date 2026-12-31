package io.github.avec112.security.internal;

import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * The source of the random values in the library. The only exception is the ephemeral keys of ECIES and X-Wing encryption,
 * which BouncyCastle makes with its own source, since HPKE has no parameter for it.
 */
public final class RandomSource {

    /**
     * The most bytes to ask for in one request. It is the limit in BouncyCastle, which is the source if the application has
     * registered it as the first provider.
     */
    public static final int MAX_REQUEST_LENGTH = 32 * 1024;

    // Secure enough for keys. getInstanceStrong() is not better for this, and can block
    private static final SecureRandom SECURE_RANDOM = forKeys(new SecureRandom());

    private RandomSource() {}

    static SecureRandom forKeys(SecureRandom random) {
        if (!BouncyCastleProvider.PROVIDER_NAME.equals(random.getProvider().getName())) {
            return random;
        }
        try {
            // BouncyCastle also has NONCEANDIV, which is not meant for keys, and which of them is the default can vary
            return SecureRandom.getInstance("DEFAULT", random.getProvider());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("BouncyCastle must support DEFAULT", e);
        }
    }

    /**
     * Returns the shared instance, which is safe to use from several threads. Ask for at most {@link #MAX_REQUEST_LENGTH}
     * bytes at a time.
     *
     * @return the instance
     */
    public static SecureRandom get() {
        return SECURE_RANDOM;
    }
}
