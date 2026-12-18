package io.github.avec112.security.crypto.hybrid;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.aes.EncryptionMode;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.BlankPlainTextException;
import io.github.avec112.security.crypto.error.MissingPlainTextException;
import io.github.avec112.security.crypto.error.MissingPrivateKeyException;
import io.github.avec112.security.crypto.error.MissingPublicKeyException;
import java.security.KeyPair;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class HybridCipherTest {

    private static final PlainText PLAIN_TEXT = new PlainText("plainText");

    private static KeyPair keyPair;

    @BeforeAll
    static void generateKeys() throws Exception {
        keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();
    }

    @Test
    void defaultsAreGcmWith256BitKey() throws Exception {
        HybridEncryptionResult result = HybridCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());

        assertThat(result.describe()).isEqualTo("GCM@256-bit");
    }

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void decryptFollowsTheKeySizeInTheResult(AesKeySize keySize) throws Exception {
        HybridEncryptionResult result =
                HybridCipher.withDefaults().withKeySize(keySize).encrypt(PLAIN_TEXT, keyPair.getPublic());

        assertThat(result.getAesKeySize()).isEqualTo(keySize);
        assertThat(HybridCipher.withDefaults().decrypt(result, keyPair.getPrivate()))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void withKeySizeDoesNotChangeTheOriginal() throws Exception {
        HybridCipher original = HybridCipher.withDefaults();

        original.withKeySize(AesKeySize.BIT_128);

        assertThat(original.encrypt(PLAIN_TEXT, keyPair.getPublic()).getAesKeySize())
                .isEqualTo(AesKeySize.BIT_256);
    }

    @Test
    void ctrIsRejectedByDefault() throws Exception {
        HybridEncryptionResult result = encryptWithCtr();

        assertThrows(
                BadCipherTextException.class, () -> HybridCipher.withDefaults().decrypt(result, keyPair.getPrivate()));
    }

    @Test
    void ctrCanBeDecryptedWhenExplicitlyAllowed() throws Exception {
        HybridEncryptionResult result = encryptWithCtr();

        PlainText decrypted = HybridCipher.withDefaults().allowCtrDecryption().decrypt(result, keyPair.getPrivate());

        assertThat(decrypted).isEqualTo(PLAIN_TEXT);
    }

    @Test
    void allowCtrDecryptionDoesNotChangeTheOriginal() throws Exception {
        HybridEncryptionResult result = encryptWithCtr();
        HybridCipher original = HybridCipher.withDefaults();

        original.allowCtrDecryption();

        assertThrows(BadCipherTextException.class, () -> original.decrypt(result, keyPair.getPrivate()));
    }

    @Test
    void wrongPrivateKeyIsReportedAsBadCipherText() throws Exception {
        HybridEncryptionResult result = HybridCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());
        KeyPair other = KeyGeneratorUtil.generateRsaKeyPair2048();

        assertThrows(
                BadCipherTextException.class, () -> HybridCipher.withDefaults().decrypt(result, other.getPrivate()));
    }

    @Test
    void incompleteJsonIsReportedAsBadCipherText() {
        HybridEncryptionResult result = HybridEncryptionResult.fromJson("{}");

        assertThrows(
                BadCipherTextException.class, () -> HybridCipher.withDefaults().decrypt(result, keyPair.getPrivate()));
    }

    @Test
    void missingArgumentsAreRejected() throws Exception {
        HybridCipher cipher = HybridCipher.withDefaults();
        HybridEncryptionResult result = cipher.encrypt(PLAIN_TEXT, keyPair.getPublic());

        assertThrows(MissingPlainTextException.class, () -> cipher.encrypt(null, keyPair.getPublic()));
        assertThrows(BlankPlainTextException.class, () -> cipher.encrypt(new PlainText(" "), keyPair.getPublic()));
        assertThrows(MissingPublicKeyException.class, () -> cipher.encrypt(PLAIN_TEXT, null));
        assertThrows(NullPointerException.class, () -> cipher.decrypt(null, keyPair.getPrivate()));
        assertThrows(MissingPrivateKeyException.class, () -> cipher.decrypt(result, null));
        assertThrows(NullPointerException.class, () -> cipher.withKeySize(null));
    }

    @SuppressWarnings("deprecation") // only the old builder can still create CTR data
    private static HybridEncryptionResult encryptWithCtr() throws Exception {
        return EncryptBuilder.encryptionBuilder()
                .key(keyPair.getPublic())
                .plainText(PLAIN_TEXT)
                .withMode(EncryptionMode.CTR)
                .build();
    }
}
