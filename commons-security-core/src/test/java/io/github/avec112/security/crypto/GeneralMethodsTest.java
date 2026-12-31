package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.pq.PostQuantumCipher;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.KeyPair;
import org.junit.jupiter.api.Test;

/**
 * The keys from the general generators work with the general methods for the same purpose. If a generator is changed to
 * another type of key, the methods must accept it too.
 */
class GeneralMethodsTest {

    private static final String DATA = "data";
    private static final PlainText TEXT = new PlainText(DATA);

    @Test
    void postQuantumEncryptionKeys() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
        PostQuantumCipher cipher = PostQuantumCipher.withDefaults();

        assertThat(CryptoUtil.postQuantumDecrypt(
                        CryptoUtil.postQuantumEncrypt(TEXT, keys.getPublic()), keys.getPrivate()))
                .isEqualTo(TEXT);
        assertThat(cipher.decryptToBytes(cipher.encrypt(new byte[] {1}, keys.getPublic()), keys.getPrivate()))
                .containsExactly(1);
    }

    @Test
    void postQuantumSigningKeys() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generatePostQuantumSigningKeyPair();
        byte[] signature = SignatureUtil.signPostQuantum(DATA, keys.getPrivate());

        assertThat(SignatureUtil.verifyPostQuantum(signature, DATA, keys.getPublic()))
                .isTrue();
        SignatureUtil.requireValidPostQuantum(signature, DATA, keys.getPublic());
        assertSigns(keys);
    }

    @Test
    void ecKeys() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEcKeyPair();

        assertThat(CryptoUtil.eciesDecrypt(CryptoUtil.eciesEncrypt(TEXT, keys.getPublic()), keys.getPrivate()))
                .isEqualTo(TEXT);
        SignatureUtil.requireValidEcdsa(SignatureUtil.signEcdsa(DATA, keys.getPrivate()), DATA, keys.getPublic());
        assertSigns(keys);
    }

    @Test
    void rsaKeys() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair();

        assertThat(CryptoUtil.rsaDecrypt(CryptoUtil.rsaEncrypt(TEXT, keys.getPublic()), keys.getPrivate()))
                .isEqualTo(TEXT);
        assertThat(CryptoUtil.hybridDecrypt(CryptoUtil.hybridEncrypt(TEXT, keys.getPublic()), keys.getPrivate()))
                .isEqualTo(TEXT);
        SignatureUtil.requireValidRsa(SignatureUtil.signRsa(DATA, keys.getPrivate()), DATA, keys.getPublic());
        assertSigns(keys);
    }

    private static void assertSigns(KeyPair keys) throws Exception {
        byte[] signature = CryptoUtil.sign(DATA, keys.getPrivate());

        CryptoUtil.requireValidSignature(signature, DATA, keys.getPublic());
        assertThat(CryptoUtil.verify(signature, DATA, keys.getPublic())).isTrue();
    }
}
