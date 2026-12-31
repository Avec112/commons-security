package io.github.avec112.security.crypto;

import static org.junit.jupiter.api.Assertions.*;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.crypto.rsa.RsaKeySize;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import java.security.Key;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.OptionalInt;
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

    // ========== Methods With the Algorithm in the Name ==========

    /** The methods with the algorithm in the name must give the same type of keys in every version. */
    @Test
    void methodsWithTheAlgorithmInTheNameGiveThatAlgorithm() {
        assertAlgorithm(KeyAlgorithm.RSA, 2048, KeyGeneratorUtil.generateRsaKeyPair2048());
        assertAlgorithm(KeyAlgorithm.RSA, 3072, KeyGeneratorUtil.generateRsaKeyPair3072());
        assertAlgorithm(KeyAlgorithm.RSA, 4096, KeyGeneratorUtil.generateRsaKeyPair4096());
        assertAlgorithm(KeyAlgorithm.EC, 256, KeyGeneratorUtil.generateSecp256r1KeyPair());
        assertAlgorithm(KeyAlgorithm.EC, 384, KeyGeneratorUtil.generateSecp384r1KeyPair());
        assertAlgorithm(KeyAlgorithm.EC, 521, KeyGeneratorUtil.generateSecp521r1KeyPair());
        assertAlgorithm(KeyAlgorithm.ED25519, 256, KeyGeneratorUtil.generateEd25519KeyPair());
        assertAlgorithm(KeyAlgorithm.X_WING, null, KeyGeneratorUtil.generateXWingKeyPair());
        assertAlgorithm(KeyAlgorithm.ML_DSA_65_ED25519, null, KeyGeneratorUtil.generateMlDsa65Ed25519KeyPair());
        assertAlgorithm(KeyAlgorithm.ML_DSA_87, null, KeyGeneratorUtil.generateMlDsa87KeyPair());
    }

    /** Post-quantum keys have no size. */
    private static void assertAlgorithm(KeyAlgorithm expected, Integer expectedSize, KeyPair keyPair) {
        OptionalInt size = expectedSize == null ? OptionalInt.empty() : OptionalInt.of(expectedSize);
        for (Key key : List.of(keyPair.getPublic(), keyPair.getPrivate())) {
            assertEquals(expected, KeyStorageUtil.getKeyMetadata(key).getAlgorithm());
            assertEquals(size, KeyStorageUtil.getKeyMetadata(key).getKeySize());
        }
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
