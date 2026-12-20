package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.password.PasswordEncoderType;
import io.github.avec112.security.crypto.password.PasswordEncoderUtil;
import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shares;
import io.github.avec112.security.encoding.EncodingUtil;
import java.security.KeyPair;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Text is never changed without warning, when it is converted to or from UTF-8. */
class StrictTextTest {

    /** One half of a surrogate pair. Java would encode it as "?". */
    private static final String INVALID = "a\uD800b";

    private static final byte[] NOT_TEXT = {(byte) 0xff, 1, 2};

    @Test
    void sharesOfBytesAreNotCombinedToText() {
        Shares shares = CryptoUtil.splitSecret(NOT_TEXT, 3, 2);

        assertThatThrownBy(() -> CryptoUtil.combineShares(shares.get(0), shares.get(1)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("bytes");
        assertThat(CryptoUtil.combineSharesToBytes(shares.get(0), shares.get(1)))
                .isEqualTo(NOT_TEXT);
    }

    @Test
    void encryptedBytesAreNotDecryptedToText() throws Exception {
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        KeyPair ec = KeyGeneratorUtil.generateSecp256r1KeyPair();
        HybridCipher hybrid = HybridCipher.withDefaults();
        byte[] ecies = EciesCipher.withDefaults().encrypt(NOT_TEXT, ec.getPublic());

        assertThatThrownBy(() -> hybrid.decrypt(hybrid.encrypt(NOT_TEXT, rsa.getPublic()), rsa.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CryptoUtil.eciesDecrypt(
                        new CipherText("v1."
                                + EncodingUtil.base64Encode(java.util.Arrays.copyOfRange(ecies, 1, ecies.length))),
                        ec.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void invalidTextIsNotEncryptedSignedOrShared() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        KeyPair ed = KeyGeneratorUtil.generateEd25519KeyPair();
        PlainText text = new PlainText(INVALID);

        assertThatThrownBy(() -> CryptoUtil.aesEncrypt(text, key)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> CryptoUtil.sign(INVALID, ed.getPrivate()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> CryptoUtil.verify(new byte[64], INVALID, ed.getPublic()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> CryptoUtil.hmac(INVALID, KeyGeneratorUtil.generateHmacKey()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> CryptoUtil.digest(INVALID)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> CryptoUtil.splitSecret(new Secret(INVALID), 3, 2))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void invalidPasswordsAreRejectedForEncryption() throws Exception {
        Password password = new Password(INVALID);

        assertThatThrownBy(() -> CryptoUtil.aesEncrypt(new PlainText("x"), password))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyStorageUtil.privateKeyToPem(
                        KeyGeneratorUtil.generateEd25519KeyPair().getPrivate(), password))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @ParameterizedTest
    @EnumSource(PasswordEncoderType.class)
    void invalidPasswordsAreNotEncoded(PasswordEncoderType type) {
        assertThatThrownBy(() -> PasswordEncoderUtil.encode(new Password(INVALID), type))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The text is not valid Unicode");
    }
}
