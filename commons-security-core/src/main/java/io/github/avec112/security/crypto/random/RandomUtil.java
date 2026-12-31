package io.github.avec112.security.crypto.random;

import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.RandomSource;

/**
 * The RandomUtil class provides utility methods for generating random values.
 */
public final class RandomUtil {

    private RandomUtil() {}

    /**
     * Populates array with random bytes using SecureRandom
     * @param size length of byte array
     * @return random bytes
     */
    public static byte[] randomBytes(int size) {
        if (size < 0) {
            throw new IllegalArgumentException("The size cannot be negative");
        }
        byte[] values = new byte[size];
        int start = 0;
        while (start < size) {
            byte[] block = new byte[Math.min(RandomSource.MAX_REQUEST_LENGTH, size - start)];
            RandomSource.get().nextBytes(block);
            System.arraycopy(block, 0, values, start, block.length);
            start += block.length;
        }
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
}
