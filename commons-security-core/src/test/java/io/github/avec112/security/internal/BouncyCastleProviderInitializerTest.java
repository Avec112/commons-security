package io.github.avec112.security.internal;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import org.junit.jupiter.api.Test;

class BouncyCastleProviderInitializerTest extends BouncyCastleProviderInitializer {

    @Test
    void doesNotChangeTheDefaultProviderOfTheApplication() {
        assertThat(Security.getProvider("BC")).isNotNull();
        assertThat(Security.getProviders()[0].getName()).isNotEqualTo("BC");
    }

    @Test
    void supportsKeysFromTheJdkProviders() throws Exception {
        KeyPair ed25519 = KeyPairGenerator.getInstance("Ed25519", "SunEC").generateKeyPair();
        KeyPair ec = KeyPairGenerator.getInstance("EC", "SunEC").generateKeyPair();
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
