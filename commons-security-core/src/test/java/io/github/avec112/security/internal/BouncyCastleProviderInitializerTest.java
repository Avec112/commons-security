package io.github.avec112.security.internal;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import org.junit.jupiter.api.Test;

class BouncyCastleProviderInitializerTest extends BouncyCastleProviderInitializer {

    @Test
    void doesNotChangeTheDefaultProviderOfTheApplication() {
        assertThat(Security.getProvider("BC")).isNotNull();
        assertThat(Security.getProviders()[0].getName().equals("BC"))
                .as("BouncyCastle is first only when the test setup put it there")
                .isEqualTo(Boolean.getBoolean("test.bouncyCastleFirst"));
    }

    @Test
    void supportsKeysFromTheJdkProviders() throws Exception {
        KeyPair ed25519 = KeyPairGenerator.getInstance("Ed25519", "SunEC").generateKeyPair();
        // The generator of SunEC does not work when BouncyCastle is the first provider, but its keys do
        KeyPair generatedEc = KeyGeneratorUtil.generateEcKeyPair(EccCurve.SECP256R1);
        KeyFactory sunEc = KeyFactory.getInstance("EC", "SunEC");
        KeyPair ec = new KeyPair(
                sunEc.generatePublic(
                        new X509EncodedKeySpec(generatedEc.getPublic().getEncoded())),
                sunEc.generatePrivate(
                        new PKCS8EncodedKeySpec(generatedEc.getPrivate().getEncoded())));
        KeyPairGenerator rsaGenerator = KeyPairGenerator.getInstance("RSA", "SunRsaSign");
        rsaGenerator.initialize(2048);
        KeyPair rsa = rsaGenerator.generateKeyPair();

        assertThat(SignatureUtil.verifyEd25519(
                        SignatureUtil.signEd25519("data", ed25519.getPrivate()), "data", ed25519.getPublic()))
                .isTrue();
        assertThat(SignatureUtil.verifyEcdsa(SignatureUtil.signEcdsa("data", ec.getPrivate()), "data", ec.getPublic()))
                .isTrue();
        assertThat(CryptoUtil.verify(CryptoUtil.sign("data", rsa.getPrivate()), "data", rsa.getPublic()))
                .isTrue();
        CipherText cipherText = CryptoUtil.rsaEncrypt(new PlainText("data"), rsa.getPublic());
        assertThat(CryptoUtil.rsaDecrypt(cipherText, rsa.getPrivate()).getValue())
                .isEqualTo("data");
    }
}
