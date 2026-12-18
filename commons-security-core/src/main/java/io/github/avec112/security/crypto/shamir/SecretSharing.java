package io.github.avec112.security.crypto.shamir;

import io.github.avec112.security.crypto.random.RandomUtil;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.Map;
import java.util.TreeMap;
import org.apache.commons.lang3.Validate;
import org.bouncycastle.crypto.threshold.ShamirSecretSplitter;
import org.bouncycastle.crypto.threshold.ShamirSplitSecret;
import org.bouncycastle.crypto.threshold.ShamirSplitSecretShare;

/**
 * Shamir's Secret Sharing of bytes with BouncyCastle, over the field GF(2^8) with the AES polynomial. Each byte of the
 * secret is shared independently of the others.
 * <p>
 * BouncyCastle accepts a threshold of one, and does not check the parts that are joined, so that is done here.
 * </p>
 */
final class SecretSharing {

    private static final ShamirSecretSplitter.Algorithm FIELD = ShamirSecretSplitter.Algorithm.AES;
    private static final int MAX_PARTS = 255; // the field has 256 elements, and 0 is the secret itself
    private static final int MAX_BLOCK_LENGTH = 65_534; // the limit in BouncyCastle

    private SecretSharing() {}

    /** Returns the parts by index, from 1 to {@code n}. */
    static Map<Integer, byte[]> split(byte[] secret, int n, int k) {
        Validate.isTrue(k > 1, "The threshold must be at least 2");
        Validate.isTrue(n >= k, "The number of shares cannot be lower than the threshold");
        Validate.isTrue(n <= MAX_PARTS, "The number of shares cannot be higher than " + MAX_PARTS);

        Map<Integer, byte[]> parts = new TreeMap<>();
        for (int index = 1; index <= n; index++) {
            parts.put(index, new byte[secret.length]);
        }
        for (int start = 0; start < secret.length; start += MAX_BLOCK_LENGTH) {
            byte[] block = Arrays.copyOfRange(secret, start, Math.min(start + MAX_BLOCK_LENGTH, secret.length));
            ShamirSplitSecretShare[] shares = ShamirSecretSplitter.getInstance(
                            FIELD, block.length, RandomUtil.secureRandom())
                    .resplit(block, k, n)
                    .getSecretShares();
            for (int index = 1; index <= n; index++) {
                System.arraycopy(encoded(shares[index - 1]), 0, parts.get(index), start, block.length);
            }
        }
        return parts;
    }

    /** Returns the secret, or meaningless bytes if there are too few parts or they do not belong together. */
    static byte[] join(Map<Integer, byte[]> parts) {
        Validate.isTrue(!parts.isEmpty(), "No parts");
        int length = parts.values().iterator().next().length;
        parts.forEach((index, part) -> {
            Validate.isTrue(index >= 1 && index <= MAX_PARTS, "The index of a share is out of range");
            Validate.isTrue(part.length == length, "The shares have different lengths");
        });

        ShamirSplitSecretShare[] shares = parts.entrySet().stream()
                .map(part -> new ShamirSplitSecretShare(part.getValue(), part.getKey()))
                .toArray(ShamirSplitSecretShare[]::new);
        try {
            return ShamirSplitSecret.getInstance(FIELD, shares).getSecret();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static byte[] encoded(ShamirSplitSecretShare share) {
        try {
            return share.getEncoded();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
