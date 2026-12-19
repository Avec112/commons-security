package io.github.avec112.security.crypto.random;

import io.github.avec112.security.encoding.EncodingUtil;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

/**
 * The RandomUtil class provides utility methods for generating random values.
 */
public class RandomUtil {

    private static final SecureRandom SECURE_RANDOM;

    static {
        SecureRandom tmp;
        try {
            // Prefer the strongest available PRNG (may block briefly on some systems)
            tmp = SecureRandom.getInstanceStrong();
        } catch (NoSuchAlgorithmException e) {
            // Fallback: standard non-blocking SecureRandom
            tmp = new SecureRandom();
        }
        SECURE_RANDOM = tmp;
    }

    private RandomUtil() {}

    /**
     * Populates array with random bytes using SecureRandom
     * @param size length of byte array
     * @return random bytes
     */
    public static byte[] randomBytes(int size) {
        byte[] values = new byte[size];
        SECURE_RANDOM.nextBytes(values);
        return values;
    }

    /**
     * Random bytes, hex encoded. The text has two characters for each byte.
     *
     * @param numberOfBytes the number of random bytes
     * @return the hex encoded bytes
     */
    public static String randomHex(int numberOfBytes) {
        return EncodingUtil.hexEncode(randomBytes(numberOfBytes));
    }

    /**
     * Random bytes, hex encoded.
     *
     * @param size the number of random bytes, which is half the length of the text
     * @return the hex encoded bytes
     * @deprecated renamed to {@link #randomHex(int)}
     */
    @Deprecated(since = "0.10.0")
    public static String randomString(int size) {
        return randomHex(size);
    }

    /**
     * Provides access to the singleton instance of SecureRandom used within the utility class.
     *
     * @return the shared SecureRandom instance for generating secure random values
     */
    public static SecureRandom secureRandom() {
        return SECURE_RANDOM;
    }
}
