package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.ecc.EccCurve;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Signing with a key in an HSM is tested in hsm.sh in the demo. */
class EcdsaWithPublicKeyTest {

    private static final String TEXT = "data æøå";
    private static final byte[] BYTES = TEXT.getBytes(StandardCharsets.UTF_8);

    /** Like a key in an HSM: it says that it is an EC key, but not its curve or value. */
    private static final PrivateKey WITHOUT_CURVE = new PrivateKey() {
        @Override
        public String getAlgorithm() {
            return "EC";
        }

        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }
    };

    @ParameterizedTest
    @EnumSource(EccCurve.class)
    void signs(EccCurve curve) throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEcKeyPair(curve);
        PrivateKey privateKey = keys.getPrivate();
        PublicKey publicKey = keys.getPublic();

        assertThat(SignatureUtil.verifyEcdsa(SignatureUtil.signEcdsa(TEXT, privateKey, publicKey), BYTES, publicKey))
                .isTrue();
        assertThat(SignatureUtil.verifyEcdsa(SignatureUtil.signEcdsa(BYTES, privateKey, publicKey), TEXT, publicKey))
                .isTrue();
    }

    @Test
    void rejectsKeysOnDifferentCurves() throws Exception {
        PrivateKey privateKey =
                KeyGeneratorUtil.generateEcKeyPair(EccCurve.SECP384R1).getPrivate();
        PublicKey publicKey =
                KeyGeneratorUtil.generateEcKeyPair(EccCurve.SECP521R1).getPublic();

        assertThatThrownBy(() -> SignatureUtil.signEcdsa(TEXT, privateKey, publicKey))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessage("The private and the public key are on different curves");
    }

    @Test
    void rejectsOtherTypesOfKeys() throws Exception {
        KeyPair ec = KeyGeneratorUtil.generateEcKeyPair();
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair();

        assertThatThrownBy(() -> SignatureUtil.signEcdsa(TEXT, rsa.getPrivate(), ec.getPublic()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessage("Key must be an EC key, but was: RSA");
        assertThatThrownBy(() -> SignatureUtil.signEcdsa(TEXT, ec.getPrivate(), rsa.getPublic()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessage("Key must be an EC key, but was: RSA");
    }

    @Test
    void saysWhatToDoWhenTheCurveIsNotKnown() {
        assertThatThrownBy(() -> SignatureUtil.signEcdsa(TEXT, WITHOUT_CURVE))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining("does not say which curve it is on")
                .hasMessageContaining("signEcdsa(data, privateKey, publicKey)");
        assertThatThrownBy(() -> SignatureUtil.sign(TEXT, WITHOUT_CURVE))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining("signEcdsa(data, privateKey, publicKey)");
    }

    @Test
    void rejectsNull() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEcKeyPair();
        PrivateKey privateKey = keys.getPrivate();
        PublicKey publicKey = keys.getPublic();

        assertThatNullPointerException()
                .isThrownBy(() -> SignatureUtil.signEcdsa((String) null, privateKey, publicKey))
                .withMessage("data cannot be null");
        assertThatNullPointerException()
                .isThrownBy(() -> SignatureUtil.signEcdsa((byte[]) null, privateKey, publicKey))
                .withMessage("data cannot be null");
        assertThatNullPointerException()
                .isThrownBy(() -> SignatureUtil.signEcdsa(TEXT, null, publicKey))
                .withMessage("privateKey cannot be null");
        assertThatNullPointerException()
                .isThrownBy(() -> SignatureUtil.signEcdsa(TEXT, privateKey, null))
                .withMessage("publicKey cannot be null");
    }
}
