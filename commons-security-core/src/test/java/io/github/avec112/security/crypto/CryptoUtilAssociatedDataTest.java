package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import io.github.avec112.security.crypto.pq.PostQuantumCipher;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;

/**
 * The facade takes the associated data as text. It gives the same format as the ciphers do with the UTF-8 bytes, and empty
 * text is the same as none.
 */
class CryptoUtilAssociatedDataTest {

    private static final PlainText PLAIN_TEXT = new PlainText("Secret");
    private static final byte[] DATA = {1, 2, 3};
    private static final String ROW_42 = "kunde/e-post/42/ø";
    private static final String ROW_43 = "kunde/e-post/43/ø";
    private static final byte[] ROW_42_BYTES = ROW_42.getBytes(StandardCharsets.UTF_8);

    @Test
    void aesTextWithKey() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        AesCipher cipher = AesCipher.withDefaults().withAssociatedData(ROW_42_BYTES);

        CipherText encrypted = CryptoUtil.aesEncrypt(PLAIN_TEXT, key, ROW_42);

        assertThat(CryptoUtil.aesDecrypt(encrypted, key, ROW_42)).isEqualTo(PLAIN_TEXT);
        assertThat(cipher.decrypt(encrypted, key)).isEqualTo(PLAIN_TEXT);
        assertThat(CryptoUtil.aesDecrypt(cipher.encrypt(PLAIN_TEXT, key), key, ROW_42))
                .isEqualTo(PLAIN_TEXT);
        assertRejected(() -> CryptoUtil.aesDecrypt(encrypted, key, ROW_43));
        assertRejected(() -> CryptoUtil.aesDecrypt(encrypted, key));
        assertThat(CryptoUtil.aesDecrypt(CryptoUtil.aesEncrypt(PLAIN_TEXT, key, ""), key))
                .isEqualTo(PLAIN_TEXT);
        assertThat(CryptoUtil.aesDecrypt(CryptoUtil.aesEncrypt(PLAIN_TEXT, key), key, ""))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void aesBytesWithKey() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        AesCipher cipher = AesCipher.withDefaults().withAssociatedData(ROW_42_BYTES);

        byte[] encrypted = CryptoUtil.aesEncrypt(DATA, key, ROW_42);

        assertThat(CryptoUtil.aesDecryptToBytes(encrypted, key, ROW_42)).isEqualTo(DATA);
        assertThat(cipher.decryptToBytes(encrypted, key)).isEqualTo(DATA);
        assertRejected(() -> CryptoUtil.aesDecryptToBytes(encrypted, key, ROW_43));
        assertRejected(() -> CryptoUtil.aesDecryptToBytes(encrypted, key));
        assertThat(CryptoUtil.aesDecryptToBytes(CryptoUtil.aesEncrypt(DATA, key, ""), key))
                .isEqualTo(DATA);
    }

    @Test
    void aesTextWithKeyRing() throws Exception {
        SecretKey oldKey = KeyGeneratorUtil.generateAesKey();
        KeyRing oldKeys = KeyRing.of("2026", oldKey);
        KeyRing keys = KeyRing.of("2027", KeyGeneratorUtil.generateAesKey()).withOldKey("2026", oldKey);
        AesCipher cipher = AesCipher.withDefaults().withAssociatedData(ROW_42_BYTES);

        CipherText encrypted = CryptoUtil.aesEncrypt(PLAIN_TEXT, oldKeys, ROW_42);

        assertThat(CryptoUtil.aesDecrypt(encrypted, keys, ROW_42)).isEqualTo(PLAIN_TEXT);
        assertThat(cipher.decrypt(encrypted, keys)).isEqualTo(PLAIN_TEXT);
        assertRejected(() -> CryptoUtil.aesDecrypt(encrypted, keys, ROW_43));
        assertRejected(() -> CryptoUtil.aesDecrypt(encrypted, keys));
        assertThat(CryptoUtil.aesDecrypt(CryptoUtil.aesEncrypt(PLAIN_TEXT, keys, ""), keys))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void aesBytesWithKeyRing() throws Exception {
        KeyRing keys = KeyRing.of("2027", KeyGeneratorUtil.generateAesKey());
        AesCipher cipher = AesCipher.withDefaults().withAssociatedData(ROW_42_BYTES);

        byte[] encrypted = CryptoUtil.aesEncrypt(DATA, keys, ROW_42);

        assertThat(CryptoUtil.aesDecryptToBytes(encrypted, keys, ROW_42)).isEqualTo(DATA);
        assertThat(cipher.decryptToBytes(encrypted, keys)).isEqualTo(DATA);
        assertRejected(() -> CryptoUtil.aesDecryptToBytes(encrypted, keys, ROW_43));
        assertRejected(() -> CryptoUtil.aesDecryptToBytes(encrypted, keys));
        assertThat(CryptoUtil.aesDecryptToBytes(CryptoUtil.aesEncrypt(DATA, keys, ""), keys))
                .isEqualTo(DATA);
    }

    @Test
    void ecies() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEcKeyPair();
        EciesCipher cipher = EciesCipher.withDefaults().withAssociatedData(ROW_42_BYTES);

        CipherText encrypted = CryptoUtil.eciesEncrypt(PLAIN_TEXT, keys.getPublic(), ROW_42);

        assertThat(CryptoUtil.eciesDecrypt(encrypted, keys.getPrivate(), ROW_42))
                .isEqualTo(PLAIN_TEXT);
        assertThat(cipher.decrypt(encrypted, keys.getPrivate())).isEqualTo(PLAIN_TEXT);
        assertRejected(() -> CryptoUtil.eciesDecrypt(encrypted, keys.getPrivate(), ROW_43));
        assertRejected(() -> CryptoUtil.eciesDecrypt(encrypted, keys.getPrivate()));
        assertThat(CryptoUtil.eciesDecrypt(
                        CryptoUtil.eciesEncrypt(PLAIN_TEXT, keys.getPublic(), ""), keys.getPrivate()))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void postQuantum() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
        PostQuantumCipher cipher = PostQuantumCipher.withDefaults().withAssociatedData(ROW_42_BYTES);

        CipherText encrypted = CryptoUtil.postQuantumEncrypt(PLAIN_TEXT, keys.getPublic(), ROW_42);

        assertThat(CryptoUtil.postQuantumDecrypt(encrypted, keys.getPrivate(), ROW_42))
                .isEqualTo(PLAIN_TEXT);
        assertThat(cipher.decrypt(encrypted, keys.getPrivate())).isEqualTo(PLAIN_TEXT);
        assertRejected(() -> CryptoUtil.postQuantumDecrypt(encrypted, keys.getPrivate(), ROW_43));
        assertRejected(() -> CryptoUtil.postQuantumDecrypt(encrypted, keys.getPrivate()));
        assertThat(CryptoUtil.postQuantumDecrypt(
                        CryptoUtil.postQuantumEncrypt(PLAIN_TEXT, keys.getPublic(), ""), keys.getPrivate()))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void hybrid() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair2048();
        HybridCipher cipher = HybridCipher.withDefaults().withAssociatedData(ROW_42_BYTES);

        HybridEncryptionResult encrypted = CryptoUtil.hybridEncrypt(PLAIN_TEXT, keys.getPublic(), ROW_42);

        assertThat(CryptoUtil.hybridDecrypt(encrypted, keys.getPrivate(), ROW_42))
                .isEqualTo(PLAIN_TEXT);
        assertThat(cipher.decrypt(encrypted, keys.getPrivate())).isEqualTo(PLAIN_TEXT);
        assertRejected(() -> CryptoUtil.hybridDecrypt(encrypted, keys.getPrivate(), ROW_43));
        assertRejected(() -> CryptoUtil.hybridDecrypt(encrypted, keys.getPrivate()));
        assertThat(CryptoUtil.hybridDecrypt(
                        CryptoUtil.hybridEncrypt(PLAIN_TEXT, keys.getPublic(), ""), keys.getPrivate()))
                .isEqualTo(PLAIN_TEXT);
    }

    /** Text that cannot be converted would otherwise give the same bytes as other text. */
    @Test
    void associatedDataMustBeValidText() {
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        assertThatThrownBy(() -> CryptoUtil.aesEncrypt(PLAIN_TEXT, key, "\uD800"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> CryptoUtil.aesEncrypt(PLAIN_TEXT, key, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("associatedData");
    }

    private static void assertRejected(org.assertj.core.api.ThrowableAssert.ThrowingCallable decryption) {
        assertThatThrownBy(decryption).isInstanceOf(BadCipherTextException.class);
    }
}
