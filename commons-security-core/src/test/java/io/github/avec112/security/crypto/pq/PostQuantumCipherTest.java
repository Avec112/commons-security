package io.github.avec112.security.crypto.pq;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PostQuantumCipherTest {

    private static final PostQuantumCipher CIPHER = PostQuantumCipher.withDefaults();
    private static final PlainText PLAIN_TEXT = new PlainText("Secret æøå");
    private static final byte[] BYTES = {0, -1, 127};
    private static final int OVERHEAD = 1 + 1120 + 16; // version, encapsulated key and tag

    private static KeyPair keys;

    @BeforeAll
    static void generateKeys() throws Exception {
        keys = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "Secret æøå"})
    void textRoundTrip(String text) throws Exception {
        CipherText cipherText = CryptoUtil.postQuantumEncrypt(new PlainText(text), keys.getPublic());

        assertThat(cipherText.getValue()).startsWith("v1.");
        assertThat(CryptoUtil.postQuantumDecrypt(cipherText, keys.getPrivate())).isEqualTo(new PlainText(text));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 100_000})
    void bytesRoundTrip(int length) throws Exception {
        byte[] data = new byte[length];

        byte[] encrypted = CIPHER.encrypt(data, keys.getPublic());

        assertThat(encrypted).hasSize(OVERHEAD + length).startsWith(1);
        assertThat(CIPHER.decryptToBytes(encrypted, keys.getPrivate())).isEqualTo(data);
    }

    /** The encoded data is the same in both variants. Only the version is written differently. */
    @Test
    void textAndBytesShareTheSameFormat() throws Exception {
        byte[] text = CIPHER.encrypt("text".getBytes(StandardCharsets.UTF_8), keys.getPublic());
        byte[] notText = CIPHER.encrypt(BYTES, keys.getPublic());

        assertThat(CIPHER.decrypt(asText(text), keys.getPrivate())).isEqualTo(new PlainText("text"));
        // Not replaced with other characters, which would change the data without warning
        assertThatThrownBy(() -> CIPHER.decrypt(asText(notText), keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class)
                .hasMessageContaining("bytes");
    }

    private static CipherText asText(byte[] encrypted) {
        return new CipherText("v1." + EncodingUtil.base64Encode(Arrays.copyOfRange(encrypted, 1, encrypted.length)));
    }

    @Test
    void encryptionIsRandomized() throws Exception {
        assertThat(CIPHER.encrypt(PLAIN_TEXT, keys.getPublic()))
                .isNotEqualTo(CIPHER.encrypt(PLAIN_TEXT, keys.getPublic()));
    }

    @Test
    void associatedDataMustMatch() throws Exception {
        PostQuantumCipher bound = CIPHER.withAssociatedData(new byte[] {1});
        CipherText cipherText = bound.encrypt(PLAIN_TEXT, keys.getPublic());

        assertThat(bound.decrypt(cipherText, keys.getPrivate())).isEqualTo(PLAIN_TEXT);
        assertThatThrownBy(() -> CIPHER.decrypt(cipherText, keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CIPHER.withAssociatedData(new byte[] {2}).decrypt(cipherText, keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void everyAlteredByteIsDetected() throws Exception {
        byte[] encrypted = CIPHER.encrypt(BYTES, keys.getPublic());

        for (int i = 0; i < encrypted.length; i++) {
            byte[] altered = encrypted.clone();
            altered[i] ^= 1;
            assertThatThrownBy(() -> CIPHER.decryptToBytes(altered, keys.getPrivate()))
                    .as("byte %d", i)
                    .isInstanceOf(BadCipherTextException.class);
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 1120, 1121, OVERHEAD - 1, OVERHEAD})
    void truncatedDataIsBadCipherText(int length) throws Exception {
        byte[] truncated = Arrays.copyOf(CIPHER.encrypt(BYTES, keys.getPublic()), length);

        assertThatThrownBy(() -> CIPHER.decryptToBytes(truncated, keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void unknownVersionIsRejected() throws Exception {
        String value = CIPHER.encrypt(PLAIN_TEXT, keys.getPublic()).getValue();

        for (String unknown : new String[] {value.replace("v1.", "v2."), value.substring(3), "v1."}) {
            assertThatThrownBy(() -> CIPHER.decrypt(new CipherText(unknown), keys.getPrivate()))
                    .isInstanceOf(BadCipherTextException.class);
        }
    }

    @Test
    void wrongKeyIsBadCipherText() throws Exception {
        KeyPair other = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
        CipherText cipherText = CIPHER.encrypt(PLAIN_TEXT, keys.getPublic());

        assertThatThrownBy(() -> CIPHER.decrypt(cipherText, other.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
    }

    /** ECIES uses the same version prefix. */
    @Test
    void eciesDataIsBadCipherText() throws Exception {
        KeyPair ec = KeyGeneratorUtil.generateEcKeyPair();
        CipherText shortText = EciesCipher.withDefaults().encrypt(PLAIN_TEXT, ec.getPublic());
        CipherText longText = EciesCipher.withDefaults().encrypt(new PlainText("x".repeat(2000)), ec.getPublic());

        assertThatThrownBy(() -> CIPHER.decrypt(shortText, keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CIPHER.decrypt(longText, keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void otherKeysAreBadConfiguration() throws Exception {
        CipherText cipherText = CIPHER.encrypt(PLAIN_TEXT, keys.getPublic());

        for (KeyPair other : new KeyPair[] {
            KeyGeneratorUtil.generateEcKeyPair(), KeyGeneratorUtil.generatePostQuantumSigningKeyPair()
        }) {
            assertThatThrownBy(() -> CIPHER.encrypt(PLAIN_TEXT, other.getPublic()))
                    .isInstanceOf(BadCipherConfigurationException.class);
            assertThatThrownBy(() -> CIPHER.decrypt(cipherText, other.getPrivate()))
                    .isInstanceOf(BadCipherConfigurationException.class);
        }
    }

    @Test
    void missingOrBlankArgumentsAreRejected() {
        CipherText cipherText = new CipherText("abc");

        assertThatThrownBy(() -> CIPHER.encrypt((PlainText) null, keys.getPublic()))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CIPHER.encrypt(PLAIN_TEXT, null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CIPHER.decrypt(null, keys.getPrivate())).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CIPHER.decrypt(new CipherText(" "), keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CIPHER.decrypt(cipherText, null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CIPHER.encrypt((byte[]) null, keys.getPublic()))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CIPHER.decryptToBytes(null, keys.getPrivate()))
                .isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> CIPHER.withAssociatedData(null)).isInstanceOf(NullPointerException.class);
    }
}
