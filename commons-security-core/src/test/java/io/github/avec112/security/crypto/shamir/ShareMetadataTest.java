package io.github.avec112.security.crypto.shamir;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.shamir.Shamir.ShareMetadata;
import java.util.Base64;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class ShareMetadataTest {

    private final Shares shares = Shamir.splitSecret(new Secret("My secret"), 5, 3);

    @Test
    void hasTheNumberAndTheThreshold() {
        assertThat(shares.stream().map(Shamir::getShareMetadata))
                .extracting(ShareMetadata::getIndex)
                .containsExactly(1, 2, 3, 4, 5);
        assertThat(shares.stream().map(Shamir::getShareMetadata))
                .extracting(ShareMetadata::getThreshold)
                .containsOnly(3);
    }

    @Test
    void hasTheHighestNumberAndThreshold() {
        Shares many = Shamir.splitSecret(new Secret("My secret"), 255, 255);

        ShareMetadata last = Shamir.getShareMetadata(many.get(254));

        assertThat(last.getIndex()).isEqualTo(255);
        assertThat(last.getThreshold()).isEqualTo(255);
    }

    @Test
    void onlySharesFromTheSameSplitHaveTheSameSet() {
        String set = Shamir.getShareMetadata(shares.get(0)).getSetId();
        Shares other = Shamir.splitSecret(new Secret("My secret"), 5, 3);

        assertThat(set).matches("[0-9a-f]{32}");
        assertThat(shares)
                .allSatisfy(share ->
                        assertThat(Shamir.getShareMetadata(share).getSetId()).isEqualTo(set));
        assertThat(Shamir.getShareMetadata(other.get(0)).getSetId()).isNotEqualTo(set);
    }

    @Test
    void theShortIdIsTheStartOfTheId() {
        ShareMetadata metadata = Shamir.getShareMetadata(share(3, 4));

        assertThat(metadata.getSetId()).isEqualTo("000102030405060708090a0b0c0d0e0f");
        assertThat(metadata.getShortSetId()).isEqualTo("0001-0203");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "v1.", "v1.AwE=", "v2.AAAA", "not a share", "v1.not Base64!"})
    void rejectsTextThatIsNotAShare(String value) {
        assertThatThrownBy(() -> Shamir.getShareMetadata(new Share(value)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsValuesThatTheLibraryNeverMakes() {
        assertInvalid(share(1, 4));
        assertInvalid(share(0, 4));
        assertInvalid(share(3, 0));
    }

    @Test
    void rejectsNull() {
        assertThatThrownBy(() -> Shamir.getShareMetadata(null)).isInstanceOf(NullPointerException.class);
    }

    private static void assertInvalid(Share share) {
        assertThatThrownBy(() -> Shamir.getShareMetadata(share))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageStartingWith("Invalid share format")
                .hasMessageNotContaining(share.getValue());
    }

    /** With the bytes 0 to 15 as the id of the set. */
    private static Share share(int threshold, int index) {
        byte[] data = new byte[2 + 16 + 65];
        data[0] = (byte) threshold;
        data[1] = (byte) index;
        IntStream.range(0, 16).forEach(i -> data[2 + i] = (byte) i);
        return new Share("v1." + Base64.getEncoder().encodeToString(data));
    }
}
