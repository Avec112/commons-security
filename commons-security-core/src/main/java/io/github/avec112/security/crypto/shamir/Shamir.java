package io.github.avec112.security.crypto.shamir;

import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.Utf8;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Value;
import org.apache.commons.lang3.Validate;

/**
 * Provides static utility methods for splitting and reconstructing secrets using
 * <a href="https://en.wikipedia.org/wiki/Shamir%27s_Secret_Sharing">Shamir's Secret Sharing</a> scheme.
 * <p>
 * This class offers a developer-friendly API with Base64-encoded {@link Share} and {@link Shares} wrappers.
 * </p>
 * <p>
 * The generated shares can be distributed among participants, such that any subset of
 * {@code k} shares can reconstruct the original secret, while fewer than {@code k}
 * reveal no information about it, except its length.
 * </p>
 * <p>
 * The secret is split together with a random key and an HMAC of the secret made with that key. A wrong result is
 * therefore detected, and since the HMAC is split too, the shares do not reveal anything that can be used to guess
 * the secret.
 * </p>
 */
public class Shamir {

    private static final String HMAC = "HmacSHA256";
    private static final int HMAC_LENGTH = 32; // both the key and the result

    private Shamir() {}

    /**
     * Splits a secret into {@code n} shares, of which any {@code k} are required to reconstruct it.
     * <p>
     * Each share has the format {@code v1.<data>}, where the data is Base64 encoded and includes the threshold, the
     * index of the share and an id that is common to the shares. The shares can later be recombined using
     * {@link #combineShares(Share...)}.
     * </p>
     *
     * @param secret the {@link Secret} to split; must not be {@code null}
     * @param totalShares the total number of shares to generate
     * @param threshold the number of shares required to recover the secret
     * @return a {@link Shares} collection containing the generated shares
     * @throws IllegalArgumentException if {@code threshold < 2}, {@code threshold > totalShares} or {@code totalShares > 255}, or the secret is empty
     */
    public static Shares splitSecret(Secret secret, int totalShares, int threshold) {
        return splitSecret(Utf8.encode(secret.getValue()), totalShares, threshold);
    }

    /**
     * Splits a secret that is not text, such as a key. The shares have the same format as for text.
     *
     * @param value the secret to split; cannot be empty
     * @param totalShares the total number of shares to generate
     * @param threshold the number of shares required to recover the secret
     * @return a {@link Shares} collection containing the generated shares
     * @throws IllegalArgumentException if {@code threshold < 2}, {@code threshold > totalShares} or {@code totalShares > 255}, or the secret is empty
     */
    public static Shares splitSecret(byte[] value, int totalShares, int threshold) {
        Validate.isTrue(value.length > 0, "The secret cannot be empty");

        byte[] splitId = RandomUtil.randomBytes(ShareContent.SPLIT_ID_LENGTH);
        byte[] key = RandomUtil.randomBytes(HMAC_LENGTH);
        byte[] protectedValue = ByteBuffer.allocate(2 * HMAC_LENGTH + value.length)
                .put(key)
                .put(hmac(key, threshold, splitId, value))
                .put(value)
                .array();

        List<Share> shares = new ArrayList<>();
        SecretSharing.split(protectedValue, totalShares, threshold)
                .forEach((index, part) -> shares.add(new ShareContent(threshold, index, splitId, part).encode()));
        return new Shares(shares);
    }

    /**
     * Reconstructs the original secret from the provided shares.
     * <p>
     * All the shares must come from the same call to {@link #splitSecret(Secret, int, int)}. Damaged and mixed shares are
     * detected. Someone who can replace enough shares can still choose another secret, so only accept shares from people
     * you trust.
     * </p>
     * <p>
     * One share can be enough: anyone who has once seen as many shares from the same split as the threshold can later
     * choose the result by replacing only their own share. Split the secret again after it has been reconstructed, if that
     * matters.
     * </p>
     *
     * @param shares the {@link Share} objects used to reconstruct the secret; at least as many as the threshold
     * @return the reconstructed {@link Secret}
     * @throws NullPointerException if {@code shares} is {@code null}
     * @throws IllegalArgumentException if there are too few shares, they do not belong
     *                                  together, or a share is damaged or has an invalid format
     */
    public static Secret combineShares(Share... shares) {
        try {
            return new Secret(Utf8.decode(combineSharesToBytes(shares)));
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException(
                    "The secret is not text. Use the method that combines the shares to bytes");
        }
    }

    /**
     * Reconstructs a secret that is not text, such as a key. Otherwise the same as {@link #combineShares(Share...)}.
     *
     * @param shares the {@link Share} objects used to reconstruct the secret; at least as many as the threshold
     * @return the reconstructed secret
     * @throws NullPointerException if {@code shares} is {@code null}
     * @throws IllegalArgumentException if there are too few shares, they do not belong
     *                                  together, or a share is damaged or has an invalid format
     */
    public static byte[] combineSharesToBytes(Share... shares) {
        Validate.notNull(shares, "Shares cannot be null");
        if (shares.length == 0) {
            throw new IllegalArgumentException("No shares were given");
        }

        return join(shares);
    }

    /**
     * Returns the number of a share, how many shares are needed, and which set it is from. An application can use it to know
     * who a share belongs to, and to reject a duplicate or a share from an old set when it is received.
     * <p>
     * The values are not secret. They are not authenticated before the shares are combined, so a share that is damaged or made
     * by someone else can have the right values.
     * </p>
     *
     * @param share the share to read
     * @return the number, threshold and set of the share
     * @throws NullPointerException if {@code share} is {@code null}
     * @throws IllegalArgumentException if the share has an invalid format. The message does not include the share
     */
    public static ShareMetadata getShareMetadata(Share share) {
        Validate.notNull(share, "Share cannot be null");
        ShareContent content = ShareContent.decode(share);
        if (content.threshold < 2 || content.index < 1) {
            throw new IllegalArgumentException(
                    "Invalid share format. The threshold or the number of the share is too low");
        }
        return new ShareMetadata(content.index, content.threshold, EncodingUtil.hexEncode(content.splitId));
    }

    private static byte[] join(Share[] shares) {
        ShareContent first = ShareContent.decode(shares[0]);
        if (first.threshold < 2) {
            // Never made by this library, and one share would be enough
            throw new IllegalArgumentException("Invalid share format. The threshold is lower than 2");
        }
        Map<Integer, byte[]> parts = new HashMap<>();
        for (Share share : shares) {
            ShareContent content = ShareContent.decode(share);
            if (!content.isFromSameSplitAs(first)) {
                throw new IllegalArgumentException("The shares do not belong together");
            }
            byte[] previous = parts.put(content.index, content.part);
            if (previous != null && !Arrays.equals(previous, content.part)) {
                throw new IllegalArgumentException("A share is wrong or damaged");
            }
        }
        if (parts.size() < first.threshold) {
            throw new IllegalArgumentException("At least " + first.threshold + " different shares are needed, but only "
                    + parts.size() + (parts.size() == 1 ? " was given" : " were given"));
        }

        byte[] protectedValue = SecretSharing.join(parts);
        if (protectedValue.length <= 2 * HMAC_LENGTH) {
            throw new IllegalArgumentException("Invalid share format. The share is too short");
        }
        byte[] key = Arrays.copyOf(protectedValue, HMAC_LENGTH);
        byte[] expected = Arrays.copyOfRange(protectedValue, HMAC_LENGTH, 2 * HMAC_LENGTH);
        byte[] value = Arrays.copyOfRange(protectedValue, 2 * HMAC_LENGTH, protectedValue.length);
        if (!MessageDigest.isEqual(expected, hmac(key, first.threshold, first.splitId, value))) {
            throw new IllegalArgumentException("A share is wrong or damaged");
        }
        return value;
    }

    private static byte[] hmac(byte[] key, int threshold, byte[] splitId, byte[] value) {
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            mac.update(ShareContent.HEADER.getBytes(StandardCharsets.US_ASCII));
            mac.update((byte) threshold);
            mac.update(splitId);
            return mac.doFinal(value);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Every Java platform must support " + HMAC, e);
        }
    }

    /** The number, threshold and set of a share. None of them are secret. */
    @Value
    @AllArgsConstructor(access = AccessLevel.PRIVATE)
    public static class ShareMetadata {
        private static final int SHORT_LENGTH = 8;

        /** The number of the share, from 1 to 255. Each share in a set has its own. */
        int index;

        /** How many different shares from the same set that are needed to recreate the secret. */
        int threshold;

        /** The id of the set, as 32 hex characters. All the shares from one split have the same, and no other shares. */
        String setId;

        /**
         * Returns the first eight characters of the id of the set, such as {@code 7F3A-91C2}. It is easier to read,
         * for example on paper. Compare {@link #getSetId()} to know if two shares are from the same set.
         *
         * @return the short id
         */
        public String getShortSetId() {
            String start = setId.substring(0, SHORT_LENGTH).toUpperCase(Locale.ROOT);
            return start.substring(0, SHORT_LENGTH / 2) + "-" + start.substring(SHORT_LENGTH / 2);
        }
    }
}
