package io.github.avec112.security.crypto.shamir;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import org.junit.jupiter.api.Test;

/** A wrong secret must never be returned as if it were right. */
class ShareFormatTest {

    private static final String HEADER = "v1.";
    private static final Secret SECRET = new Secret("My secret æøå");

    private final Shares shares = Shamir.splitSecret(SECRET, 5, 3);

    @Test
    void hasAVersion() {
        assertThat(shares).allSatisfy(share -> assertThat(share.getValue()).startsWith(HEADER));
    }

    @Test
    void acceptsMoreSharesThanNeeded() {
        assertThat(Shamir.combineShares(shares.get(4), shares.get(1), shares.get(0), shares.get(3)))
                .isEqualTo(SECRET);
    }

    @Test
    void countsTheSameShareOnce() {
        assertRejected("At least 3 different shares are needed", shares.get(0), shares.get(1), shares.get(1));
        assertThat(Shamir.combineShares(shares.get(0), shares.get(1), shares.get(1), shares.get(2)))
                .isEqualTo(SECRET);
    }

    @Test
    void saysTheThresholdWhenOneShareIsGiven() {
        assertRejected("At least 3 different shares are needed, but only 1 was given", shares.get(0));
    }

    @Test
    void rejectsNoShares() {
        assertRejected("No shares were given");
    }

    /** The library never makes a threshold lower than 2, so one share must never be enough. */
    @Test
    void rejectsAThresholdLowerThanTwo() {
        Share thresholdOne = change(shares.get(0), 0, 3 ^ 1);
        Share otherThresholdOne = change(shares.get(1), 0, 3 ^ 1);
        Share thresholdZero = change(shares.get(0), 0, 3);

        assertRejected("Invalid share format", thresholdOne);
        assertRejected("Invalid share format", thresholdOne, otherThresholdOne);
        assertRejected("Invalid share format", thresholdZero, change(shares.get(1), 0, 3));
    }

    @Test
    void rejectsShareFromAnotherSplitOfTheSameSecret() {
        Shares other = Shamir.splitSecret(SECRET, 5, 3);

        assertRejected("do not belong together", shares.get(0), shares.get(1), other.get(2));
    }

    @Test
    void rejectsShareWithoutVersion() {
        Share unversioned = new Share(shares.get(1).getValue().substring(HEADER.length()));

        assertRejected("Invalid share format", shares.get(0), unversioned, shares.get(2));
        assertRejected("Invalid share format", unversioned, unversioned);
    }

    @Test
    void rejectsAChangeInAnyByte() {
        int length = payload(shares.get(2)).length;

        for (int i = 0; i < length; i++) {
            Share changed = change(shares.get(2), i, 1);
            assertThatThrownBy(() -> Shamir.combineShares(shares.get(0), shares.get(1), changed))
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
    void rejectsShareThatIsNotBase64() {
        Share damaged = new Share(shares.get(1).getValue() + "!");

        assertRejected("not valid Base64", shares.get(0), damaged, shares.get(2));
    }

    @Test
    void rejectsEmptySecret() {
        assertThatThrownBy(() -> Shamir.splitSecret(new Secret(""), 5, 3)).isInstanceOf(IllegalArgumentException.class);
    }

    private static void assertRejected(String message, Share... shares) {
        assertThatThrownBy(() -> Shamir.combineShares(shares))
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
}
