package io.github.avec112.security.crypto.rsa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RsaKeySizeTest {

    @Test
    void getKeySize() {
        assertEquals(2048, RsaKeySize.BIT_2048.getKeySize());
        assertEquals(3072, RsaKeySize.BIT_3072.getKeySize());
        assertEquals(4096, RsaKeySize.BIT_4096.getKeySize());
    }

    @ParameterizedTest
    @ValueSource(ints = {2048, 3072, 4096})
    void ofBits(int bits) {
        assertEquals(bits, RsaKeySize.ofBits(bits).getKeySize());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1024, 2047})
    void ofBitsRejectsOtherSizes(int bits) {
        assertThrows(IllegalArgumentException.class, () -> RsaKeySize.ofBits(bits));
    }
}
