package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** A signature from outside can contain anything, and is then invalid like any other wrong signature. */
class MalformedSignatureTest {

    @ParameterizedTest
    @ValueSource(ints = {0, 5, 64, 256})
    void isInvalid(int length) throws Exception {
        byte[] signature = new byte[length];

        assertThat(SignatureUtil.verifyEcdsa(
                        signature,
                        "data",
                        KeyGeneratorUtil.generateSecp256r1KeyPair().getPublic()))
                .isFalse();
        assertThat(SignatureUtil.verifyEd25519(
                        signature,
                        "data",
                        KeyGeneratorUtil.generateEd25519KeyPair().getPublic()))
                .isFalse();
        assertThat(SignatureUtil.verify(
                        signature,
                        "data",
                        KeyGeneratorUtil.generateRsaKeyPair2048().getPublic()))
                .isFalse();
    }
}
