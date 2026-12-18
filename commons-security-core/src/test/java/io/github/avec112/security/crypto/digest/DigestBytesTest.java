package io.github.avec112.security.crypto.digest;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.CryptoUtil;
import java.io.ByteArrayInputStream;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

/** The expected values are published test vectors. */
class DigestBytesTest {

    private static final byte[] ABC = {'a', 'b', 'c'};
    private static final String ABC_SHA_512_256 = "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23";
    private static final String ABC_SHA_256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    @Test
    void bytes() throws Exception {
        assertThat(CryptoUtil.hexDigest(ABC)).isEqualTo(ABC_SHA_512_256);
        assertThat(CryptoUtil.digest(ABC)).isEqualTo(HexFormat.of().parseHex(ABC_SHA_512_256));
        assertThat(CryptoUtil.base64Digest(ABC)).isEqualTo(CryptoUtil.base64Digest("abc"));
        assertThat(DigestUtil.digest(ABC, DigestAlgorithm.SHA_256))
                .isEqualTo(HexFormat.of().parseHex(ABC_SHA_256));
    }

    @Test
    void emptyFileHasADigest() throws Exception {
        assertThat(CryptoUtil.hexDigest(new byte[0]))
                .isEqualTo("c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a");
    }

    @Test
    void stream() throws Exception {
        assertThat(CryptoUtil.digest(new ByteArrayInputStream(ABC)))
                .isEqualTo(HexFormat.of().parseHex(ABC_SHA_512_256));
        assertThat(DigestUtil.digest(new ByteArrayInputStream(ABC), DigestAlgorithm.SHA_256))
                .isEqualTo(HexFormat.of().parseHex(ABC_SHA_256));

        byte[] large = new byte[100_000];
        assertThat(CryptoUtil.digest(new ByteArrayInputStream(large))).isEqualTo(CryptoUtil.digest(large));
    }
}
