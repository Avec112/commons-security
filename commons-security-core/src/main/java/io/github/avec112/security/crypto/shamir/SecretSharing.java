package io.github.avec112.security.crypto.shamir;

import io.github.avec112.security.crypto.random.RandomUtil;
import java.util.Map;
import java.util.TreeMap;
import org.apache.commons.lang3.Validate;

/**
 * Shamir's Secret Sharing of bytes, over the field GF(2^8) with the AES polynomial. Each byte of the secret is the
 * constant term of its own random polynomial, and part {@code x} holds the values of the polynomials at {@code x}.
 * <p>
 * All the other coefficients must be uniformly random, zero included. Otherwise fewer than {@code k} parts rule out
 * some values of the secret.
 * </p>
 */
final class SecretSharing {

    static final int MAX_PARTS = 255; // the field has 256 elements, and 0 is the secret itself

    private SecretSharing() {}

    /** Returns the parts by index, from 1 to {@code n}. */
    static Map<Integer, byte[]> split(byte[] secret, int n, int k) {
        Validate.isTrue(k > 1, "The threshold must be at least 2");
        Validate.isTrue(n >= k, "The number of shares cannot be lower than the threshold");
        Validate.isTrue(n <= MAX_PARTS, "The number of shares cannot be higher than " + MAX_PARTS);

        byte[][] coefficients = new byte[k][];
        coefficients[0] = secret;
        for (int degree = 1; degree < k; degree++) {
            coefficients[degree] = RandomUtil.randomBytes(secret.length);
        }

        Map<Integer, byte[]> parts = new TreeMap<>();
        for (int x = 1; x <= n; x++) {
            parts.put(x, evaluate(coefficients, x));
        }
        return parts;
    }

    /** Returns the secret, or meaningless bytes if there are too few parts or they do not belong together. */
    static byte[] join(Map<Integer, byte[]> parts) {
        Validate.isTrue(!parts.isEmpty(), "No parts");
        int length = parts.values().iterator().next().length;
        parts.forEach((x, part) -> {
            Validate.isTrue(x >= 1 && x <= MAX_PARTS, "The index of a share is out of range");
            Validate.isTrue(part.length == length, "The shares have different lengths");
        });

        // Lagrange interpolation at 0
        byte[] secret = new byte[length];
        parts.forEach((x, part) -> {
            int weight = 1;
            for (int other : parts.keySet()) {
                if (other != x) {
                    weight = multiply(weight, multiply(other, invert(other ^ x)));
                }
            }
            for (int i = 0; i < length; i++) {
                secret[i] ^= (byte) multiply(part[i] & 0xff, weight);
            }
        });
        return secret;
    }

    private static byte[] evaluate(byte[][] coefficients, int x) {
        byte[] result = new byte[coefficients[0].length];
        for (int degree = coefficients.length - 1; degree >= 0; degree--) {
            for (int i = 0; i < result.length; i++) {
                result[i] = (byte) (multiply(result[i] & 0xff, x) ^ coefficients[degree][i]);
            }
        }
        return result;
    }

    /** Uses neither tables nor branches, since those would make the timing depend on the secret. */
    private static int multiply(int a, int b) {
        int product = 0;
        for (int bit = 0; bit < 8; bit++) {
            product ^= -(b >> bit & 1) & a;
            a = (a << 1) ^ (-(a >> 7) & 0x11b);
        }
        return product;
    }

    /** {@code a^254}, which is the inverse since {@code a^255 = 1}. */
    private static int invert(int a) {
        int result = 1;
        for (int i = 0; i < 254; i++) {
            result = multiply(result, a);
        }
        return result;
    }
}
