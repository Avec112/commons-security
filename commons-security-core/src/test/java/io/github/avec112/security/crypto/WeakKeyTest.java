package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.Test;

/** Weak keys must not be used to protect new data. Existing data can still be decrypted and verified. */
class WeakKeyTest extends BouncyCastleProviderInitializer {

    private static final PlainText PLAIN_TEXT = new PlainText("Secret");

    @Test
    void rsaEncryption() throws Exception {
        KeyPair weak = rsa1024();

        assertThatThrownBy(() -> CryptoUtil.rsaEncrypt(PLAIN_TEXT, weak.getPublic()))
                .isInstanceOf(BadCipherConfigurationException.class)
                .hasMessageContaining("at least 2048 bits");
    }

    @Test
    void hybridEncryption() throws Exception {
        KeyPair weak = rsa1024();

        assertThatThrownBy(() -> CryptoUtil.hybridEncrypt(PLAIN_TEXT, weak.getPublic()))
                .isInstanceOf(BadCipherConfigurationException.class)
                .hasMessageContaining("at least 2048 bits");
    }

    @Test
    void rsaSignature() throws Exception {
        KeyPair weak = rsa1024();

        assertThatThrownBy(() -> CryptoUtil.sign("data", weak.getPrivate()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining("at least 2048 bits");
    }

    @Test
    void ecdsaSignature() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "BC");
        generator.initialize(new ECGenParameterSpec("secp192r1"));
        KeyPair weak = generator.generateKeyPair();

        assertThatThrownBy(() -> SignatureUtil.signEcdsa("data", weak.getPrivate()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining("secp256r1, secp384r1 or secp521r1");
    }

    private static KeyPair rsa1024() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        return generator.generateKeyPair();
    }
}
