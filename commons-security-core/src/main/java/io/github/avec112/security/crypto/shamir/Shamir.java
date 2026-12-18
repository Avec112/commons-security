package io.github.avec112.security.crypto.shamir;

import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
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

    /** The format until 0.9.0, which has neither a version, the threshold nor a way to detect a wrong result. */
    private static final Pattern UNVERSIONED_SHARE = Pattern.compile("^(\\d{1,3})\\+(.*)$");

    private Shamir() {}

    /**
     * Splits a secret into {@code n} shares, of which any {@code k} are required to reconstruct it.
     * <p>
     * Each share has the format {@code v1.<data>}, where the data is Base64 encoded and includes the threshold, the
     * index of the share and an id that is common to the shares. The shares can later be recombined using
     * {@link #getSecret(Share...)}.
     * </p>
     *
     * @param secret the {@link Secret} to split; must not be {@code null}
     * @param n total number of shares to generate
     * @param k threshold number of shares required to recover the secret
     * @return a {@link Shares} collection containing the generated shares
     * @throws IllegalArgumentException if {@code k < 2}, {@code k > n} or {@code n > 255}, or the secret is empty
     */
    public static Shares getShares(Secret secret, int n, int k) {
        return getShares(secret.getValue().getBytes(StandardCharsets.UTF_8), n, k);
    }

    /**
     * Splits a secret that is not text, such as a key. The shares have the same format as for text.
     *
     * @param value the secret to split; cannot be empty
     * @param n total number of shares to generate
     * @param k threshold number of shares required to recover the secret
     * @return a {@link Shares} collection containing the generated shares
     * @throws IllegalArgumentException if {@code k < 2}, {@code k > n} or {@code n > 255}, or the secret is empty
     */
    public static Shares getShares(byte[] value, int n, int k) {
        Validate.isTrue(value.length > 0, "The secret cannot be empty");

        byte[] splitId = RandomUtil.randomBytes(ShareContent.SPLIT_ID_LENGTH);
        byte[] key = RandomUtil.randomBytes(HMAC_LENGTH);
        byte[] protectedValue = ByteBuffer.allocate(2 * HMAC_LENGTH + value.length)
                .put(key)
                .put(hmac(key, k, splitId, value))
                .put(value)
                .array();

        List<Share> shares = new ArrayList<>();
        SecretSharing.split(protectedValue, n, k)
                .forEach((index, part) -> shares.add(new ShareContent(k, index, splitId, part).encode()));
        return new Shares(shares);
    }

    /**
     * Reconstructs the original secret from the provided shares.
     * <p>
     * All the shares must come from the same call to {@link #getShares(Secret, int, int)}. The secret is only returned
     * if it is the one that was split.
     * </p>
     * <p>
     * Shares from versions before 0.10.0 are also supported, but not together with newer ones. They do not contain
     * what is needed to detect errors, so with too few or wrong shares the result is a wrong secret.
     * </p>
     *
     * @param shares the {@link Share} objects used to reconstruct the secret; at least as many as the threshold
     * @return the reconstructed {@link Secret}
     * @throws IllegalArgumentException if {@code shares} is {@code null}, there are too few shares, they do not belong
     *                                  together, or a share is damaged or has an invalid format
     */
    public static Secret getSecret(Share... shares) {
        return new Secret(new String(getSecretAsBytes(shares), StandardCharsets.UTF_8));
    }

    /**
     * Reconstructs a secret that is not text, such as a key. Otherwise the same as {@link #getSecret(Share...)}.
     *
     * @param shares the {@link Share} objects used to reconstruct the secret; at least as many as the threshold
     * @return the reconstructed secret
     * @throws IllegalArgumentException if {@code shares} is {@code null}, there are too few shares, they do not belong
     *                                  together, or a share is damaged or has an invalid format
     */
    public static byte[] getSecretAsBytes(Share... shares) {
        Validate.notNull(shares, "Shares cannot be null");
        if (shares.length < 2) {
            throw new IllegalArgumentException("Argument Share must have at least two shares");
        }

        long supported = Arrays.stream(shares).filter(ShareContent::isSupported).count();
        if (supported == 0) {
            return joinUnversioned(shares);
        }
        if (supported == shares.length) {
            return join(shares);
        }
        // Also covers a share that is not in any known format
        Arrays.stream(shares).filter(share -> !ShareContent.isSupported(share)).forEach(Shamir::decodeUnversioned);
        throw new IllegalArgumentException("The shares do not belong together");
    }

    private static byte[] join(Share[] shares) {
        ShareContent first = ShareContent.decode(shares[0]);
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
                    + parts.size() + " were given");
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

    private static byte[] joinUnversioned(Share[] shares) {
        Map<Integer, byte[]> parts = new HashMap<>();
        for (Share share : shares) {
            Map.Entry<Integer, byte[]> part = decodeUnversioned(share);
            if (parts.put(part.getKey(), part.getValue()) != null) {
                throw new IllegalArgumentException("The same share is given more than once");
            }
        }
        return SecretSharing.join(parts);
    }

    private static Map.Entry<Integer, byte[]> decodeUnversioned(Share share) {
        String indexAndPart = new String(EncodingUtil.base64Decode(share.getValue()), StandardCharsets.UTF_8);
        Matcher matcher = UNVERSIONED_SHARE.matcher(indexAndPart);
        if (!matcher.matches()) {
            // Must not include the share
            throw new IllegalArgumentException("Invalid share format");
        }
        return Map.entry(Integer.parseInt(matcher.group(1)), EncodingUtil.base64Decode(matcher.group(2)));
    }
}
