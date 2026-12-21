package io.github.avec112.security.crypto.shamir;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ShamirTest {

    private Secret expectedSecret = new Secret("My secret!");
    private Shares shares;

    @BeforeEach
    void setUp() {
        shares = Shamir.splitSecret(expectedSecret, 5, 3);
    }

    @Test
    void testShamir() {
        final Secret actual = Shamir.combineShares(shares.get(0), shares.get(2), shares.get(4));

        assertEquals(expectedSecret, actual);
    }

    @Test
    void testShamirToFewShares() {
        IllegalArgumentException e =
                assertThrows(IllegalArgumentException.class, () -> Shamir.combineShares(shares.get(0), shares.get(2)));

        assertEquals("At least 3 different shares are needed, but only 2 were given", e.getMessage());
    }

    @Test
    void testShamirWrongShareEncodedOnce() {

        byte[] wrongShare = "just wrong".getBytes(StandardCharsets.UTF_8);
        String encodeOnce = encode(wrongShare);

        assertThrows(
                IllegalArgumentException.class,
                () -> Shamir.combineShares(shares.get(0), shares.get(2), new Share(encodeOnce)));
    }

    @Test
    void testShamirWrongShareEncodedTwice() {
        // given
        // Create a completely invalid share that cannot match "index+data" format
        Share invalidShare = new Share("### definitely invalid base64 ###");

        // when / then
        assertThrows(
                IllegalArgumentException.class,
                () -> Shamir.combineShares(shares.get(0), shares.get(2), invalidShare),
                "Invalid share should trigger IllegalArgumentException");
    }

    @Test
    void testShamirLargeSecret() {
        expectedSecret = new Secret(longSecret());
        shares = Shamir.splitSecret(expectedSecret, 4, 2);

        final Secret actual = Shamir.combineShares(shares.get(1), shares.get(3));

        assertEquals(expectedSecret, actual);
    }

    @Test
    void testInvalidThresholdGreaterThanTotal() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Shamir.splitSecret(expectedSecret, 3, 5),
                "Should throw when threshold (k) is greater than total shares (n)");
    }

    @Test
    void testInvalidThresholdLessThanOne() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Shamir.splitSecret(expectedSecret, 5, 0),
                "Should throw when threshold (k) is less than 1");
    }

    @Test
    void testInvalidTotalSharesLessThanOne() {
        assertThrows(
                IllegalArgumentException.class,
                () -> Shamir.splitSecret(expectedSecret, 0, 0),
                "Should throw when total shares (n) is less than 1");
    }

    @Test
    void testAll3of5CombinationsReconstruct() {
        // Verify every combination of 3 shares (out of 5) reconstructs the original secret.
        List<int[]> triples = combinations(5, 3);
        assertEquals(10, triples.size(), "Sanity check: C(5,3) must be 10");

        for (int[] idx : triples) {
            Secret reconstructed = Shamir.combineShares(shares.get(idx[0]), shares.get(idx[1]), shares.get(idx[2]));
            assertEquals(
                    expectedSecret,
                    reconstructed,
                    "Failed for indices: [" + idx[0] + "," + idx[1] + "," + idx[2] + "]");
        }
    }

    @Test
    void testAll2of5CombinationsDoNotReconstruct() {
        List<int[]> pairs = combinations(5, 2);
        assertEquals(10, pairs.size(), "Sanity check: C(5,2) must be 10");

        for (int[] idx : pairs) {
            assertThrows(
                    IllegalArgumentException.class,
                    () -> Shamir.combineShares(shares.get(idx[0]), shares.get(idx[1])),
                    "Unexpected success for indices: [" + idx[0] + "," + idx[1] + "]");
        }
    }

    @Test
    void testFourAndFiveOfFiveAlsoReconstruct() {
        assertEquals(expectedSecret, Shamir.combineShares(shares.get(0), shares.get(1), shares.get(2), shares.get(3)));
        assertEquals(
                expectedSecret,
                Shamir.combineShares(shares.get(0), shares.get(1), shares.get(2), shares.get(3), shares.get(4)));
    }

    @Test
    void testAllGeneratedSharesAreUnique() {
        // given
        int totalShares = 10;
        int threshold = 3;
        Secret secret = new Secret("My unique secret");

        // when
        Shares shares = Shamir.splitSecret(secret, totalShares, threshold);

        // then
        // Ensure we have the expected count
        assertEquals(totalShares, shares.size(), "Number of shares should equal totalShares");

        // Extract all encoded share values into a Set
        Set<String> uniqueValues = new HashSet<>();
        for (Share share : shares) {
            boolean added = uniqueValues.add(share.getValue());
            assertTrue(added, "Duplicate share detected: " + share.getValue());
        }

        // Alternatively (cleaner assertion)
        assertEquals(totalShares, uniqueValues.size(), "All generated shares should be unique");
    }

    @Test
    void testShareEncodingIsNotIdempotent() {
        // given
        Secret secret = new Secret("Idempotence test secret");
        Shares shares = Shamir.splitSecret(secret, 5, 3);
        Share validShare = shares.get(0);

        // when - encode the share value a second time
        String doubleEncoded =
                Base64.getEncoder().encodeToString(validShare.getValue().getBytes(StandardCharsets.UTF_8));
        Share invalidShare = new Share(doubleEncoded);

        // then
        // reconstruction using the double-encoded share must not succeed
        assertThrows(
                IllegalArgumentException.class,
                () -> Shamir.combineShares(shares.get(1), shares.get(2), invalidShare),
                "Double-encoded share should not be considered valid");
    }

    @Test
    void testInvalidShareIsNotExposedInExceptionMessage() {
        String shareData = "sensitive share data";
        Share invalidShare = new Share(encode(shareData.getBytes(StandardCharsets.UTF_8)));

        IllegalArgumentException e = assertThrows(
                IllegalArgumentException.class, () -> Shamir.combineShares(shares.get(0), shares.get(2), invalidShare));

        assertFalse(e.getMessage().contains(shareData), "Share data must not be exposed");
    }

    @Test
    void testSharesAreImmutable() {
        assertThrows(
                UnsupportedOperationException.class, () -> shares.getShares().clear());

        Iterator<Share> iterator = shares.iterator();
        iterator.next();
        assertThrows(UnsupportedOperationException.class, iterator::remove);
    }

    // --- Helpers ---

    private static List<int[]> combinations(int n, int k) {
        // Generates all index combinations of size k from [0..n-1].
        List<int[]> result = new ArrayList<>();
        int[] combo = new int[k];
        for (int i = 0; i < k; i++) combo[i] = i;
        while (true) {
            result.add(combo.clone());
            int i = k - 1;
            while (i >= 0 && combo[i] == n - k + i) i--;
            if (i < 0) break;
            combo[i]++;
            for (int j = i + 1; j < k; j++) combo[j] = combo[j - 1] + 1;
        }
        return result;
    }

    private String longSecret() {
        byte[] array = new byte[100000]; // 100 Kb
        new Random().nextBytes(array);
        return encode(array);
    }

    private String encode(byte[] b) {
        return Base64.getEncoder().encodeToString(b);
    }

    @Test
    void sharesCanBeStreamed() {
        Shares shares = Shamir.splitSecret(new Secret("secret"), 3, 2);

        assertEquals(shares.getShares(), shares.stream().toList());
    }
}
