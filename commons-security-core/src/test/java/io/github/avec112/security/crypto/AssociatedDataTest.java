package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

/** Data can be bound to a context, such as a user id, so that it cannot be moved to another one. */
class AssociatedDataTest {

    private static final PlainText PLAIN_TEXT = new PlainText("Secret");
    private static final byte[] ALICE = "user:alice".getBytes(StandardCharsets.UTF_8);
    private static final byte[] BOB = "user:bob".getBytes(StandardCharsets.UTF_8);

    @Test
    void aesWithKey() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        AesCipher cipher = AesCipher.withDefaults();
        CipherText cipherText = cipher.withAssociatedData(ALICE).encrypt(PLAIN_TEXT, key);

        assertThat(cipher.withAssociatedData(ALICE).decrypt(cipherText, key)).isEqualTo(PLAIN_TEXT);
        assertThatThrownBy(() -> cipher.withAssociatedData(BOB).decrypt(cipherText, key))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> cipher.decrypt(cipherText, key)).isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void aesWithPassword() throws Exception {
        Password password = new Password("password");
        AesCipher alice = AesCipher.withDefaults().withAssociatedData(ALICE);
        byte[] encrypted = alice.encrypt(new byte[] {1, 2}, password);

        assertThat(alice.decryptToBytes(encrypted, password)).containsExactly(1, 2);
        assertThatThrownBy(
                        () -> AesCipher.withDefaults().withAssociatedData(BOB).decryptToBytes(encrypted, password))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void hybrid() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair2048();
        HybridCipher alice = HybridCipher.withDefaults().withAssociatedData(ALICE);
        HybridEncryptionResult result = alice.encrypt(PLAIN_TEXT, keys.getPublic());

        assertThat(alice.decrypt(result, keys.getPrivate())).isEqualTo(PLAIN_TEXT);
        assertThatThrownBy(() ->
                        HybridCipher.withDefaults().withAssociatedData(BOB).decrypt(result, keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void ecies() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEcKeyPair();
        EciesCipher alice = EciesCipher.withDefaults().withAssociatedData(ALICE);
        CipherText cipherText = alice.encrypt(PLAIN_TEXT, keys.getPublic());

        assertThat(alice.decrypt(cipherText, keys.getPrivate())).isEqualTo(PLAIN_TEXT);
        assertThatThrownBy(
                        () -> EciesCipher.withDefaults().withAssociatedData(BOB).decrypt(cipherText, keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void isKeptWhenTheKeySizeIsChangedAndCannotBeAltered() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        byte[] context = ALICE.clone();
        AesCipher cipher = AesCipher.withDefaults().withAssociatedData(context);
        context[0]++;

        CipherText cipherText = cipher.withKeySize(io.github.avec112.security.crypto.aes.AesKeySize.BIT_128)
                .encrypt(PLAIN_TEXT, key);

        assertThat(AesCipher.withDefaults().withAssociatedData(ALICE).decrypt(cipherText, key))
                .isEqualTo(PLAIN_TEXT);
    }
}
