package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.Password;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.List;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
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

    /** An RSASSA-PSS key can say which hash it must be used with. The library only uses SHA-256. */
    @ParameterizedTest
    @CsvSource({"SHA-512, 64", "SHA-384, 48", "SHA-256, 64"})
    void rsaKeysForOtherParameters(String hash, int saltLength) throws Exception {
        PSSParameterSpec parameters = pss(hash, saltLength);
        KeyPair jdkKeys = rsaPssKeys(parameters);
        Signature signer = Signature.getInstance("RSASSA-PSS", "SunRsaSign");
        signer.setParameter(parameters);
        signer.initSign(jdkKeys.getPrivate());
        signer.update(DATA);
        byte[] signature = signer.sign();

        assertRejected(jdkKeys, signature, "SHA-256");
        assertRejected(loaded(jdkKeys), signature, "SHA-256");
    }

    @Test
    void rsaPssKeysForTheRightOrNoParameters() throws Exception {
        for (PSSParameterSpec parameters : Arrays.asList(null, pss("SHA-256", 32), pss("SHA-256", 20))) {
            KeyPair jdkKeys = rsaPssKeys(parameters);
            for (KeyPair keys : List.of(jdkKeys, loaded(jdkKeys))) {
                byte[] signature = CryptoUtil.sign(DATA, keys.getPrivate());

                assertThat(CryptoUtil.verify(signature, DATA, keys.getPublic())).isTrue();
                assertThat(CryptoUtil.verify(signature, "other", keys.getPublic()))
                        .isFalse();
            }
        }
    }

    private static PSSParameterSpec pss(String hash, int saltLength) {
        return new PSSParameterSpec(hash, "MGF1", new MGF1ParameterSpec(hash), saltLength, 1);
    }

    private static KeyPair rsaPssKeys(PSSParameterSpec parameters) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSASSA-PSS", "SunRsaSign");
        generator.initialize(new RSAKeyGenParameterSpec(2048, RSAKeyGenParameterSpec.F4, parameters));
        return generator.generateKeyPair();
    }

    /** The same keys, as the library loads them. */
    private static KeyPair loaded(KeyPair keys) throws Exception {
        Password password = new Password("password");
        return new KeyPair(
                KeyStorageUtil.publicKeyFromPem(KeyStorageUtil.publicKeyToPem(keys.getPublic())),
                KeyStorageUtil.privateKeyFromPem(
                        KeyStorageUtil.privateKeyToPem(keys.getPrivate(), password), password));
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
