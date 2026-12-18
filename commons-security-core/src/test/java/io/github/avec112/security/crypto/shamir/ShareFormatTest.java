package io.github.avec112.security.crypto.shamir;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import org.junit.jupiter.api.Test;

/** A wrong secret must never be returned as if it were right. */
class ShareFormatTest {

    private static final String HEADER = "v1.";
    private static final Secret SECRET = new Secret("My secret æøå");

    // The format until 0.9.0, without a version
    private static final Share OLD_SHARE_1 = oldShare(1, 'a');
    private static final Share OLD_SHARE_2 = oldShare(2, 'b');

    private final Shares shares = Shamir.getShares(SECRET, 5, 3);

    @Test
    void hasAVersion() {
        assertThat(shares).allSatisfy(share -> assertThat(share.getValue()).startsWith(HEADER));
    }

    @Test
    void acceptsMoreSharesThanNeeded() {
        assertThat(Shamir.getSecret(shares.get(4), shares.get(1), shares.get(0), shares.get(3)))
                .isEqualTo(SECRET);
    }

    @Test
    void countsTheSameShareOnce() {
        assertRejected("At least 3 different shares are needed", shares.get(0), shares.get(1), shares.get(1));
        assertThat(Shamir.getSecret(shares.get(0), shares.get(1), shares.get(1), shares.get(2)))
                .isEqualTo(SECRET);
    }

    @Test
    void rejectsShareFromAnotherSplitOfTheSameSecret() {
        Shares other = Shamir.getShares(SECRET, 5, 3);

        assertRejected("do not belong together", shares.get(0), shares.get(1), other.get(2));
    }

    @Test
    void rejectsShareInTheOldFormatTogetherWithNewOnes() {
        assertRejected("do not belong together", shares.get(0), shares.get(1), shares.get(2), OLD_SHARE_1);
        assertRejected("do not belong together", OLD_SHARE_1, shares.get(0));
    }

    @Test
    void rejectsAChangeInAnyByte() {
        int length = payload(shares.get(2)).length;

        for (int i = 0; i < length; i++) {
            Share changed = change(shares.get(2), i, 1);
            assertThatThrownBy(() -> Shamir.getSecret(shares.get(0), shares.get(1), changed))
                    .as("byte %d", i)
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    /** Otherwise two participants could hide that a third one is needed, and get a wrong secret. */
    @Test
    void rejectsALowerThresholdInAllShares() {
        assertRejected("wrong or damaged", change(shares.get(0), 0, 3 ^ 2), change(shares.get(1), 0, 3 ^ 2));
    }

    @Test
    void rejectsTruncatedShare() {
        assertRejected("Invalid share format", shares.get(0), new Share(HEADER));
        assertRejected("Invalid share format", shares.get(0), new Share(HEADER + "AwE="));
    }

    @Test
    void rejectsEmptySecret() {
        assertThatThrownBy(() -> Shamir.getShares(new Secret(""), 5, 3)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void doesNotCheckOldShares() {
        assertThat(Shamir.getSecret(OLD_SHARE_1, OLD_SHARE_2).getValue()).hasSize(1);
        assertRejected("more than once", OLD_SHARE_1, OLD_SHARE_1);
    }

    private static void assertRejected(String message, Share... shares) {
        assertThatThrownBy(() -> Shamir.getSecret(shares))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(message);
    }

    private static byte[] payload(Share share) {
        return Base64.getDecoder().decode(share.getValue().replace(HEADER, ""));
    }

    private static Share change(Share share, int index, int difference) {
        byte[] payload = payload(share);
        payload[index] ^= (byte) difference;
        return new Share(HEADER + Base64.getEncoder().encodeToString(payload));
    }

    private static Share oldShare(int index, char data) {
        Base64.Encoder encoder = Base64.getEncoder();
        String part = encoder.encodeToString(new byte[] {(byte) data});
        return new Share(encoder.encodeToString((index + "+" + part).getBytes()));
    }
}
