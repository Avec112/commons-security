package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A key that is not supported must not look like an invalid signature. The signatures here are valid, and the answer
 * must be the same whatever the order of the providers is.
 */
class UnsupportedKeyTest {

    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    private static final String TEXT = "data";
    private static final byte[] DATA = TEXT.getBytes(StandardCharsets.UTF_8);

    @ParameterizedTest
    @ValueSource(strings = {"secp224r1", "secp256k1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"})
    void otherCurves(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", BC);
        generator.initialize(new ECGenParameterSpec(curve));
        KeyPair keys = generator.generateKeyPair();
        byte[] signature = validSignature("SHA256withECDSA", keys);

        assertRejected(keys, signature, "secp256r1, secp384r1 or secp521r1");
        assertThatThrownBy(() -> SignatureUtil.signEcdsa(TEXT, keys.getPrivate()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.verifyEcdsa(signature, TEXT, keys.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.requireValidEcdsa(signature, TEXT, keys.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
    }

    /** The JDK calls both Ed25519 and Ed448 keys EdDSA. */
    @Test
    void ed448FromTheJdk() throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("Ed448", "SunEC").generateKeyPair();
        Signature signer = Signature.getInstance("Ed448", "SunEC");
        signer.initSign(keys.getPrivate());
        signer.update(DATA);

        assertRejected(keys, signer.sign(), "");
    }

    @Test
    void ed448FromBouncyCastle() throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("Ed448", BC).generateKeyPair();

        assertRejected(keys, validSignature("Ed448", keys), "");
    }

    @Test
    void keysForEncryption() throws Exception {
        assertRejected(KeyGeneratorUtil.generateXWingKeyPair(), new byte[64], "cannot be used for signatures");
    }

    private static void assertRejected(KeyPair keys, byte[] signature, String message) {
        assertThatThrownBy(() -> CryptoUtil.sign(DATA, keys.getPrivate()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining(message);
        assertThatThrownBy(() -> CryptoUtil.verify(signature, DATA, keys.getPublic()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining(message);
        assertThatThrownBy(() -> CryptoUtil.requireValidSignature(signature, DATA, keys.getPublic()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining(message);
    }

    private static byte[] validSignature(String algorithm, KeyPair keys) throws Exception {
        Signature signature = Signature.getInstance(algorithm, BC);
        signature.initSign(keys.getPrivate());
        signature.update(DATA);
        byte[] bytes = signature.sign();
        signature.initVerify(keys.getPublic());
        signature.update(DATA);
        assertThat(signature.verify(bytes)).isTrue();
        return bytes;
    }
}
