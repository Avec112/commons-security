package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PostQuantumSignatureTest {

    private static final int SIGNATURE_BYTES = 3373;
    private static final int ML_DSA_BYTES = 3309;
    private static final String TEXT = "Signed æøå";

    private static KeyPair keys;

    @BeforeAll
    static void generateKeys() throws Exception {
        keys = KeyGeneratorUtil.generatePostQuantumSigningKeyPair();
    }

    @Test
    void theKeyChoosesTheAlgorithm() throws Exception {
        byte[] signature = CryptoUtil.sign(TEXT, keys.getPrivate());

        assertThat(signature).hasSize(SIGNATURE_BYTES);
        assertThat(CryptoUtil.verify(signature, TEXT, keys.getPublic())).isTrue();
        assertThat(SignatureUtil.verifyPostQuantum(signature, TEXT, keys.getPublic()))
                .isTrue();
        assertThat(CryptoUtil.verify(signature, "Other text", keys.getPublic())).isFalse();
    }

    @Test
    void signsBytes() throws Exception {
        byte[] data = {0, -1, 127};

        byte[] signature = SignatureUtil.signPostQuantum(data, keys.getPrivate());

        assertThat(CryptoUtil.verify(signature, data, keys.getPublic())).isTrue();
        assertThat(CryptoUtil.verify(signature, new byte[0], keys.getPublic())).isFalse();
    }

    @Test
    void signsEmptyBytes() throws Exception {
        byte[] signature = CryptoUtil.sign(new byte[0], keys.getPrivate());

        assertThat(CryptoUtil.verify(signature, new byte[0], keys.getPublic())).isTrue();
    }

    /** Both algorithms have to be broken to forge a signature, so one valid part is not enough. */
    @ParameterizedTest
    @ValueSource(ints = {0, ML_DSA_BYTES - 1, ML_DSA_BYTES, SIGNATURE_BYTES - 1})
    void bothPartsMustBeValid(int index) throws Exception {
        byte[] signature = SignatureUtil.signPostQuantum(TEXT, keys.getPrivate());
        signature[index] ^= 1;

        assertThat(SignatureUtil.verifyPostQuantum(signature, TEXT, keys.getPublic()))
                .isFalse();
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 31, 64, ML_DSA_BYTES, SIGNATURE_BYTES - 1, SIGNATURE_BYTES + 1})
    void signatureOfWrongLengthIsNotValid(int length) throws Exception {
        byte[] signature = Arrays.copyOf(SignatureUtil.signPostQuantum(TEXT, keys.getPrivate()), length);

        assertThat(CryptoUtil.verify(signature, TEXT, keys.getPublic())).isFalse();
    }

    @Test
    void signatureFromAnotherKeyIsNotValid() throws Exception {
        KeyPair other = KeyGeneratorUtil.generatePostQuantumSigningKeyPair();

        assertThat(CryptoUtil.verify(CryptoUtil.sign(TEXT, other.getPrivate()), TEXT, keys.getPublic()))
                .isFalse();
    }

    @Test
    void otherKeysAreRejected() throws Exception {
        KeyPair ed25519 = KeyGeneratorUtil.generateEd25519KeyPair();
        byte[] signature = SignatureUtil.signPostQuantum(TEXT, keys.getPrivate());

        assertThatThrownBy(() -> SignatureUtil.signPostQuantum(TEXT, ed25519.getPrivate()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.verifyPostQuantum(signature, TEXT, ed25519.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.signEd25519(TEXT, keys.getPrivate()))
                .isInstanceOf(InvalidKeyException.class);
    }

    @Test
    void encryptionKeysCannotBeUsedForSignatures() throws Exception {
        KeyPair encryption = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();

        assertThatThrownBy(() -> CryptoUtil.sign(TEXT, encryption.getPrivate()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining("cannot be used for signatures");
        assertThatThrownBy(() -> CryptoUtil.verify(new byte[SIGNATURE_BYTES], TEXT, encryption.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
    }
}
