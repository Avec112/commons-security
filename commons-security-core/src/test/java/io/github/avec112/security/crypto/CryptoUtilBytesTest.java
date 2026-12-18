package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.mac.HmacUtil;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.KeyPair;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

/** The facade must accept data that is not text, in the same way as the classes behind it. */
class CryptoUtilBytesTest {

    // Not valid UTF-8, so the test fails if the data is converted to text on the way
    private static final byte[] DATA = {(byte) 0xFF, 0, (byte) 0xC3, 0x28, (byte) 0x80};
    private static final byte[] OTHER_DATA = {(byte) 0xFE, 0, (byte) 0xC3, 0x28, (byte) 0x80};

    @Test
    void aesEncryptedBytesCanBeReadByAesCipher() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        byte[] encrypted = CryptoUtil.aesEncrypt(DATA, key);

        assertThat(AesCipher.withDefaults().decryptToBytes(encrypted, key)).isEqualTo(DATA);
    }

    @Test
    void aesDecryptsBytesFromAesCipher() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        byte[] encrypted = AesCipher.withDefaults().encrypt(DATA, key);

        assertThat(CryptoUtil.aesDecryptToBytes(encrypted, key)).isEqualTo(DATA);
    }

    @Test
    void signedBytesCanBeVerifiedBySignatureUtil() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateEd25519KeyPair();

        byte[] signature = CryptoUtil.sign(DATA, keyPair.getPrivate());

        assertThat(SignatureUtil.verify(signature, DATA, keyPair.getPublic())).isTrue();
    }

    @Test
    void verifyAcceptsOnlyTheSignedBytes() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateEd25519KeyPair();
        byte[] signature = SignatureUtil.sign(DATA, keyPair.getPrivate());

        assertThat(CryptoUtil.verify(signature, DATA, keyPair.getPublic())).isTrue();
        assertThat(CryptoUtil.verify(signature, OTHER_DATA, keyPair.getPublic()))
                .isFalse();
    }

    @Test
    void hmacOfBytesIsTheSameAsFromHmacUtil() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateHmacKey();

        assertThat(CryptoUtil.hmac(DATA, key)).isEqualTo(HmacUtil.hmac(DATA, key));
    }

    @Test
    void verifyHmacAcceptsOnlyTheSameBytes() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateHmacKey();
        byte[] hmac = HmacUtil.hmac(DATA, key);

        assertThat(CryptoUtil.verifyHmac(hmac, DATA, key)).isTrue();
        assertThat(CryptoUtil.verifyHmac(hmac, OTHER_DATA, key)).isFalse();
    }
}
