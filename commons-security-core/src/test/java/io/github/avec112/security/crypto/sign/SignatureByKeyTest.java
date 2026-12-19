package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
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
}
