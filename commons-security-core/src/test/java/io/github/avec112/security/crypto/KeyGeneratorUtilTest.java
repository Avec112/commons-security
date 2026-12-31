package io.github.avec112.security.crypto;

import static org.junit.jupiter.api.Assertions.*;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.crypto.rsa.RsaKeySize;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Unit tests for the methods in the {@code KeyGeneratorUtil} class.
 * This test class validates the generation and integrity of RSA key pairs using different key sizes.
 * Additionally, it ensures that generated key pairs meet expected criteria.
 */
@Execution(ExecutionMode.CONCURRENT)
class KeyGeneratorUtilTest extends BouncyCastleProviderInitializer {

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void generateAesKey(AesKeySize keySize) throws Exception {
        int expectedKeySizeInBytes = keySize.getKeySize() / 8;
        final SecretKey secretKey = KeyGeneratorUtil.generateAesKey(keySize);
        assertNotNull(secretKey);
        assertEquals(expectedKeySizeInBytes, secretKey.getEncoded().length);
    }

    @Test
    void generateDefaultAesKey() throws Exception {
        int expectedKeySizeInBytes = AesKeySize.BIT_256.getKeySize() / 8;

        final SecretKey secretKey = KeyGeneratorUtil.generateAesKey();

        assertNotNull(secretKey);
        assertEquals(expectedKeySizeInBytes, secretKey.getEncoded().length);
    }

    @ParameterizedTest
    @EnumSource(RsaKeySize.class)
    void generateRsaKeyPair(RsaKeySize keySize) throws Exception {
        final KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(keySize);
        assertKeyPairNotNull(keyPair);
        assertKeyPairBitLengthEquals(keyPair, keySize.getKeySize());
    }

    @Test
    void generateDefaultRsaKeyPair() throws Exception {

        // Arrange
        RsaKeySize defaultKeySize = RsaKeySize.BIT_3072;

        // Act
        final KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair();

        // Assert
        assertKeyPairNotNull(keyPair);
        assertKeyPairBitLengthEquals(keyPair, defaultKeySize.getKeySize());
    }

    @Test
    void generateRsaKeyPair4096() throws Exception {
        final KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair4096();
        assertKeyPairNotNull(keyPair);
        assertKeyPairBitLengthEquals(keyPair, RsaKeySize.BIT_4096.getKeySize());
    }

    @Test
    void generateRsaKeyPair3072() throws Exception {
        final KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair3072();
        assertKeyPairNotNull(keyPair);
        assertKeyPairBitLengthEquals(keyPair, RsaKeySize.BIT_3072.getKeySize());
    }

    @Test
    void generateRsaKeyPair2048() throws Exception {
        final KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();
        assertKeyPairNotNull(keyPair);
        assertKeyPairBitLengthEquals(keyPair, RsaKeySize.BIT_2048.getKeySize());
    }

    private static void assertKeyPairNotNull(KeyPair keyPair) {
        assertNotNull(keyPair.getPrivate());
        assertNotNull(keyPair.getPublic());
    }

    private static void assertKeyPairBitLengthEquals(KeyPair keyPair, int bitLength) {
        int publicBits = ((RSAPublicKey) keyPair.getPublic()).getModulus().bitLength();
        int privateBits = ((RSAPrivateKey) keyPair.getPrivate()).getModulus().bitLength();
        assertEquals(bitLength, publicBits);
        assertEquals(bitLength, privateBits);
    }

    // ========== Post-Quantum Key Generation Tests ==========

    /** The methods with the algorithm in the name must give the same type of keys in every version. */
    @Test
    void methodsWithTheAlgorithmInTheNameGiveThatAlgorithm() {
        assertAlgorithm(KeyAlgorithm.X_WING, KeyGeneratorUtil.generateXWingKeyPair());
        assertAlgorithm(KeyAlgorithm.ML_DSA_65_ED25519, KeyGeneratorUtil.generateMlDsa65Ed25519KeyPair());
    }

    private static void assertAlgorithm(KeyAlgorithm expected, KeyPair keyPair) {
        assertEquals(
                expected, KeyStorageUtil.getKeyMetadata(keyPair.getPublic()).getAlgorithm());
        assertEquals(
                expected, KeyStorageUtil.getKeyMetadata(keyPair.getPrivate()).getAlgorithm());
    }

    // ========== ECC Key Generation Tests ==========

    @Test
    void testGenerateEd25519KeyPair() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateEd25519KeyPair();

        assertNotNull(keyPair);
        assertNotNull(keyPair.getPublic());
        assertNotNull(keyPair.getPrivate());
        assertEquals("Ed25519", keyPair.getPublic().getAlgorithm());
        assertEquals("Ed25519", keyPair.getPrivate().getAlgorithm());
    }

    @Test
    void testGenerateSecp256r1KeyPair() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();

        assertNotNull(keyPair);
        assertNotNull(keyPair.getPublic());
        assertNotNull(keyPair.getPrivate());
        assertEquals("EC", keyPair.getPublic().getAlgorithm());
        assertEquals("EC", keyPair.getPrivate().getAlgorithm());
        assertEquals(256, curveSize(keyPair));
    }

    @Test
    void testGenerateSecp384r1KeyPair() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateSecp384r1KeyPair();

        assertNotNull(keyPair);
        assertNotNull(keyPair.getPublic());
        assertNotNull(keyPair.getPrivate());
        assertEquals("EC", keyPair.getPublic().getAlgorithm());
        assertEquals("EC", keyPair.getPrivate().getAlgorithm());
    }

    @Test
    void testGenerateSecp521r1KeyPair() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateSecp521r1KeyPair();

        assertNotNull(keyPair);
        assertNotNull(keyPair.getPublic());
        assertNotNull(keyPair.getPrivate());
        assertEquals("EC", keyPair.getPublic().getAlgorithm());
        assertEquals("EC", keyPair.getPrivate().getAlgorithm());
    }

    @Test
    void testGenerateEcKeyPairWithDefaultCurve() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateEcKeyPair();

        assertNotNull(keyPair);
        assertNotNull(keyPair.getPublic());
        assertNotNull(keyPair.getPrivate());
        assertEquals("EC", keyPair.getPublic().getAlgorithm());
        assertEquals(384, curveSize(keyPair));
    }

    @Test
    void testGenerateEcKeyPairWithSpecificCurve() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateEcKeyPair(EccCurve.SECP384R1);

        assertNotNull(keyPair);
        assertNotNull(keyPair.getPublic());
        assertNotNull(keyPair.getPrivate());
        assertEquals("EC", keyPair.getPublic().getAlgorithm());
    }

    private static int curveSize(KeyPair keyPair) {
        return ((ECPublicKey) keyPair.getPublic()).getParams().getOrder().bitLength();
    }
}
