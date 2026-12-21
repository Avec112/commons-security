package io.github.avec112.security.crypto.aes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AesKeySizeTest {

    @Test
    void getKeySize() {
        assertEquals(128, AesKeySize.BIT_128.getKeySize());
        assertEquals(192, AesKeySize.BIT_192.getKeySize());
        assertEquals(256, AesKeySize.BIT_256.getKeySize());
    }

    @ParameterizedTest
    @ValueSource(ints = {128, 192, 256})
    void ofBits(int bits) {
        assertEquals(bits, AesKeySize.ofBits(bits).getKeySize());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 127, 512})
    void ofBitsRejectsOtherSizes(int bits) {
        assertThrows(IllegalArgumentException.class, () -> AesKeySize.ofBits(bits));
    }
}
