package io.github.avec112.security.crypto.aes;

import static org.junit.jupiter.api.Assertions.*;

import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Set;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class AesUtilTest {

    // Reuse one SecureRandom instance across tests
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    @Test
    void getRandomNonce_returnsExpectedLengthAndIsRandom() {
        // Arrange
        int length = 12;

        // Act
        byte[] nonce1 = AesUtil.getRandomNonce(length);
        byte[] nonce2 = AesUtil.getRandomNonce(length);

        // Assert
        assertNotNull(nonce1);
        assertEquals(length, nonce1.length);
        assertFalse(java.util.Arrays.equals(nonce1, nonce2), "Nonces should be different on each call");
    }

    /**
     * 1 byte Secure Random Nonce has 256 possible results.
     * With 10000 tries we should hit every one by a good margin.
     * This test validates that SecureRandom properly distributes values.
     */
    @ParameterizedTest
    @ValueSource(ints = 10000)
    void getRandomNonce_producesFullRangeOfByteValues(int iterations) {
        // Arrange
        Set<Byte> uniqueValues = new HashSet<>();

        // Act
        for (int i = 0; i < iterations; i++) {
            uniqueValues.add(AesUtil.getRandomNonce(1)[0]);
        }

        // Assert
        assertEquals(
                256,
                uniqueValues.size(),
                "1-byte nonce should produce all 256 possible byte values over " + iterations + " iterations");
    }

    @Test
    void getAESKeyFromPassword_derivesDeterministicKey() throws Exception {
        // Arrange
        char[] password = "StrongPassword!".toCharArray();
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);

        // Act
        SecretKey key1 = AesUtil.getAESKeyFromPassword(password, salt, 256);
        SecretKey key2 = AesUtil.getAESKeyFromPassword(password, salt, 256);

        // Assert
        assertArrayEquals(
                key1.getEncoded(),
                key2.getEncoded(),
                "PBKDF2 should produce deterministic keys for same password+salt");
    }

    @Test
    void getAESKeyFromPassword_differentSaltProducesDifferentKey() throws Exception {
        // Arrange
        char[] password = "StrongPassword!".toCharArray();
        byte[] salt1 = new byte[16];
        byte[] salt2 = new byte[16];
        SECURE_RANDOM.nextBytes(salt1);
        SECURE_RANDOM.nextBytes(salt2);

        // Act
        SecretKey key1 = AesUtil.getAESKeyFromPassword(password, salt1, 256);
        SecretKey key2 = AesUtil.getAESKeyFromPassword(password, salt2, 256);

        // Assert
        assertFalse(
                java.util.Arrays.equals(key1.getEncoded(), key2.getEncoded()),
                "Different salts should produce different keys");
    }
}
