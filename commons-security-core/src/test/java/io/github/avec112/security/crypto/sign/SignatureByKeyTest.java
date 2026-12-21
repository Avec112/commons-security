package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import org.junit.jupiter.api.Test;

/** {@code sign} and {@code verify} choose the algorithm from the type of the key. */
class SignatureByKeyTest {

    private static final String DATA = "data";

    @Test
    void rsaKeyGivesRsaSignature() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair2048();

        assertThat(SignatureUtil.verifyRsa(CryptoUtil.sign(DATA, keys.getPrivate()), DATA, keys.getPublic()))
                .isTrue();
        assertThat(CryptoUtil.verify(SignatureUtil.signRsa(DATA, keys.getPrivate()), DATA, keys.getPublic()))
                .isTrue();
    }

    @Test
    void ecKeyGivesEcdsaSignature() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateSecp384r1KeyPair();

        assertThat(SignatureUtil.verifyEcdsa(CryptoUtil.sign(DATA, keys.getPrivate()), DATA, keys.getPublic()))
                .isTrue();
        assertThat(CryptoUtil.verify(SignatureUtil.signEcdsa(DATA, keys.getPrivate()), DATA, keys.getPublic()))
                .isTrue();
    }

    @Test
    void ed25519KeyGivesEd25519Signature() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEd25519KeyPair();

        byte[] signature = CryptoUtil.sign(DATA, keys.getPrivate());

        assertThat(signature).isEqualTo(SignatureUtil.signEd25519(DATA, keys.getPrivate()));
        assertThat(CryptoUtil.verify(signature, DATA, keys.getPublic())).isTrue();
        assertThat(CryptoUtil.verify(signature, "other", keys.getPublic())).isFalse();
    }

    /** The JDK calls the algorithm of the key EdDSA, while BouncyCastle calls it Ed25519. */
    @Test
    void acceptsEd25519KeysFromTheJdk() throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("Ed25519", "SunEC").generateKeyPair();

        assertThat(CryptoUtil.verify(CryptoUtil.sign(DATA, keys.getPrivate()), DATA, keys.getPublic()))
                .isTrue();
    }

    @Test
    void rejectsKeysThatCannotSign() throws Exception {
        KeyPair keys = KeyPairGenerator.getInstance("X25519").generateKeyPair();

        assertThatThrownBy(() -> CryptoUtil.sign(DATA, keys.getPrivate())).isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> CryptoUtil.verify(new byte[64], DATA, keys.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
    }

    @Test
    void explicitRsaRejectsOtherKeys() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEd25519KeyPair();

        assertThatThrownBy(() -> SignatureUtil.signRsa(DATA, keys.getPrivate()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.verifyRsa(new byte[256], DATA, keys.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
    }

    /** The methods for one algorithm, with text and with bytes. */
    @Test
    void explicitMethodsRejectOtherData() throws Exception {
        String other = "other";
        byte[] otherBytes = other.getBytes(StandardCharsets.UTF_8);

        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        byte[] rsaSignature = SignatureUtil.signRsa("data", rsa.getPrivate());
        assertThat(SignatureUtil.verifyRsa(rsaSignature, "data", rsa.getPublic()))
                .isTrue();
        assertThat(SignatureUtil.verifyRsa(rsaSignature, other, rsa.getPublic()))
                .isFalse();
        assertThat(SignatureUtil.verifyRsa(rsaSignature, otherBytes, rsa.getPublic()))
                .isFalse();

        KeyPair ec = KeyGeneratorUtil.generateSecp256r1KeyPair();
        byte[] ecSignature = SignatureUtil.signEcdsa("data", ec.getPrivate());
        assertThat(SignatureUtil.verifyEcdsa(ecSignature, "data", ec.getPublic()))
                .isTrue();
        assertThat(SignatureUtil.verifyEcdsa(ecSignature, other, ec.getPublic()))
                .isFalse();
        assertThat(SignatureUtil.verifyEcdsa(ecSignature, otherBytes, ec.getPublic()))
                .isFalse();

        KeyPair ed25519 = KeyGeneratorUtil.generateEd25519KeyPair();
        byte[] ed25519Signature = SignatureUtil.signEd25519("data", ed25519.getPrivate());
        assertThat(SignatureUtil.verifyEd25519(ed25519Signature, "data", ed25519.getPublic()))
                .isTrue();
        assertThat(SignatureUtil.verifyEd25519(ed25519Signature, other, ed25519.getPublic()))
                .isFalse();
        assertThat(SignatureUtil.verifyEd25519(ed25519Signature, otherBytes, ed25519.getPublic()))
                .isFalse();

        KeyPair postQuantum = KeyGeneratorUtil.generatePostQuantumSigningKeyPair();
        byte[] pqSignature = SignatureUtil.signPostQuantum("data", postQuantum.getPrivate());
        assertThat(SignatureUtil.verifyPostQuantum(pqSignature, "data", postQuantum.getPublic()))
                .isTrue();
        assertThat(SignatureUtil.verifyPostQuantum(pqSignature, other, postQuantum.getPublic()))
                .isFalse();
        assertThat(SignatureUtil.verifyPostQuantum(pqSignature, otherBytes, postQuantum.getPublic()))
                .isFalse();
    }
}
