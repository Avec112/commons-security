package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.Key;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.function.Supplier;
import java.util.stream.Stream;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

/** Any code in the JVM can replace the source of BouncyCastle, so the library must not depend on it for its keys. */
@Isolated("Replaces the source of random values for the whole JVM")
class RandomSourceUseTest {

    @BeforeEach
    void replaceTheSourceOfBouncyCastle() {
        CryptoServicesRegistrar.setSecureRandom(new FixedSource());
    }

    @AfterEach
    void restoreTheSourceOfBouncyCastle() {
        CryptoServicesRegistrar.setSecureRandom(null);
    }

    static Stream<Named<Supplier<Key>>> generators() {
        return Stream.of(
                Named.of("AES", () -> KeyGeneratorUtil.generateAesKey(AesKeySize.BIT_256)),
                Named.of("HMAC", KeyGeneratorUtil::generateHmacKey),
                Named.of("RSA", privateKey(KeyGeneratorUtil::generateRsaKeyPair2048)),
                Named.of("EC", privateKey(() -> KeyGeneratorUtil.generateEcKeyPair(EccCurve.SECP256R1))),
                Named.of("Ed25519", privateKey(KeyGeneratorUtil::generateEd25519KeyPair)),
                Named.of("X-Wing", privateKey(KeyGeneratorUtil::generatePostQuantumEncryptionKeyPair)),
                Named.of("ML-DSA-65 with Ed25519", privateKey(KeyGeneratorUtil::generatePostQuantumSigningKeyPair)),
                Named.of("ML-DSA-87", privateKey(KeyGeneratorUtil::generateMlDsa87KeyPair)));
    }

    private static Supplier<Key> privateKey(Supplier<KeyPair> generator) {
        return () -> generator.get().getPrivate();
    }

    /** With the fixed source, the keys would be equal. */
    @ParameterizedTest
    @MethodSource("generators")
    void keysAreNotMadeWithTheSourceOfBouncyCastle(Supplier<Key> generator) {
        byte[] first = generator.get().getEncoded();
        byte[] second = generator.get().getEncoded();

        assertThat(first).isNotEqualTo(second);
    }

    /** FIPS 204 recommends randomness when signing, which protects the key against side channels. */
    @ParameterizedTest
    @EnumSource(names = {"ML_DSA_65_ED25519", "ML_DSA_87"})
    void postQuantumSignaturesAreRandomized(KeyAlgorithm algorithm) throws Exception {
        KeyPair keys = algorithm == KeyAlgorithm.ML_DSA_87
                ? KeyGeneratorUtil.generateMlDsa87KeyPair()
                : KeyGeneratorUtil.generateMlDsa65Ed25519KeyPair();

        byte[] first = SignatureUtil.signPostQuantum("data", keys.getPrivate());
        byte[] second = SignatureUtil.signPostQuantum("data", keys.getPrivate());

        assertThat(first).isNotEqualTo(second);
        assertThat(SignatureUtil.verifyPostQuantum(first, "data", keys.getPublic()))
                .isTrue();
        assertThat(SignatureUtil.verifyPostQuantum(second, "data", keys.getPublic()))
                .isTrue();
    }

    /** Always gives the same bytes. */
    private static final class FixedSource extends SecureRandom {

        private static final long serialVersionUID = 1L;

        @Override
        public void nextBytes(byte[] bytes) {
            Arrays.fill(bytes, (byte) 7);
        }
    }
}
