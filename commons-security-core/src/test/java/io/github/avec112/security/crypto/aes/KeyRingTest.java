package io.github.avec112.security.crypto.aes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Keys can be replaced without losing access to what was encrypted with the old ones. */
class KeyRingTest {

    private static final AesCipher CIPHER = AesCipher.withDefaults();
    private static final PlainText PLAIN_TEXT = new PlainText("Secret æøå");
    private static final byte[] BYTES = {0, -1, 127};

    private SecretKey oldKey;
    private SecretKey newKey;
    private KeyRing before;
    private KeyRing after;

    @BeforeEach
    void rotateKey() throws Exception {
        oldKey = KeyGeneratorUtil.generateAesKey();
        newKey = KeyGeneratorUtil.generateAesKey();
        before = KeyRing.of("2026", oldKey);
        after = KeyRing.of("2027", newKey).withOldKey("2026", oldKey);
    }

    @Test
    void textFromBeforeTheRotationCanBeRead() throws Exception {
        CipherText cipherText = CryptoUtil.aesEncrypt(PLAIN_TEXT, before);

        assertThat(cipherText.getValue()).startsWith("v1.keyid.2026.");
        assertThat(CryptoUtil.aesDecrypt(cipherText, after)).isEqualTo(PLAIN_TEXT);
    }

    @Test
    void newTextIsEncryptedWithTheCurrentKey() throws Exception {
        CipherText cipherText = CryptoUtil.aesEncrypt(PLAIN_TEXT, after);

        assertThat(cipherText.getValue()).startsWith("v1.keyid.2027.");
        assertThat(CryptoUtil.aesDecrypt(cipherText, KeyRing.of("2027", newKey)))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void bytesFromBeforeTheRotationCanBeRead() throws Exception {
        byte[] encrypted = CryptoUtil.aesEncrypt(BYTES, before);

        assertThat(encrypted).startsWith(1, 1, 4, '2', '0', '2', '6');
        assertThat(CryptoUtil.aesDecryptToBytes(encrypted, after)).isEqualTo(BYTES);
        assertThat(CryptoUtil.aesDecryptToBytes(CryptoUtil.aesEncrypt(new byte[0], before), after))
                .isEmpty();
    }

    @Test
    void streamFromBeforeTheRotationCanBeRead() throws Exception {
        byte[] data = new byte[200_000];
        Arrays.fill(data, (byte) 7);

        byte[] encrypted = encryptStream(data, before);

        assertThat(encrypted).startsWith(2, 1, 4, '2', '0', '2', '6');
        assertThat(decryptStream(encrypted, after)).isEqualTo(data);
    }

    @Test
    void removedKeyIsReportedWithItsId() throws Exception {
        KeyRing onlyNew = KeyRing.of("2027", newKey);
        CipherText text = CIPHER.encrypt(PLAIN_TEXT, before);
        byte[] bytes = CIPHER.encrypt(BYTES, before);
        byte[] stream = encryptStream(BYTES, before);

        assertThatThrownBy(() -> CIPHER.decrypt(text, onlyNew))
                .isInstanceOf(BadCipherTextException.class)
                .hasMessageContaining("2026");
        assertThatThrownBy(() -> CIPHER.decryptToBytes(bytes, onlyNew))
                .isInstanceOf(BadCipherTextException.class)
                .hasMessageContaining("2026");
        assertThatThrownBy(() -> decryptStream(stream, onlyNew))
                .isInstanceOf(BadCipherTextException.class)
                .hasMessageContaining("2026");
    }

    /** Both ids have the same key here, so only the authentication of the id can detect it. */
    @Test
    void alteredIdIsDetected() throws Exception {
        KeyRing sameKey = KeyRing.of("2027", oldKey).withOldKey("2026", oldKey);
        CipherText text = CIPHER.encrypt(PLAIN_TEXT, before);
        byte[] bytes = CIPHER.encrypt(BYTES, before);
        byte[] stream = encryptStream(BYTES, before);
        bytes[6] = '7';
        stream[6] = '7';

        assertThatThrownBy(() -> CIPHER.decrypt(
                        new CipherText(text.getValue().replace("v1.keyid.2026.", "v1.keyid.2027.")), sameKey))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CIPHER.decryptToBytes(bytes, sameKey)).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> decryptStream(stream, sameKey)).isInstanceOf(BadCipherTextException.class);
    }

    /** Applications that started with a single key must be able to start rotating it. */
    @Test
    void dataWithoutKeyIdCanBeReadWithAnyKeyInTheRing() throws Exception {
        assertThat(CIPHER.decrypt(CIPHER.encrypt(PLAIN_TEXT, oldKey), after)).isEqualTo(PLAIN_TEXT);
        assertThat(CIPHER.decrypt(CIPHER.encrypt(PLAIN_TEXT, newKey), after)).isEqualTo(PLAIN_TEXT);
        assertThat(CIPHER.decryptToBytes(CIPHER.encrypt(BYTES, oldKey), after)).isEqualTo(BYTES);
    }

    @Test
    void dataWithoutKeyIdFromAnotherKeyIsBadCipherText() throws Exception {
        CipherText cipherText = CIPHER.encrypt(PLAIN_TEXT, KeyGeneratorUtil.generateAesKey());

        assertThatThrownBy(() -> CIPHER.decrypt(cipherText, after)).isInstanceOf(BadCipherTextException.class);
    }

    /** The stream can only be read once, so the keys cannot be tried one by one. */
    @Test
    void streamWithoutKeyIdIsRejected() throws Exception {
        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
        CIPHER.encrypt(new ByteArrayInputStream(BYTES), encrypted, oldKey);

        assertThatThrownBy(() -> decryptStream(encrypted.toByteArray(), after))
                .isInstanceOf(BadCipherTextException.class)
                .hasMessageContaining("no key id");
    }

    @Test
    void associatedDataIsRequired() throws Exception {
        AesCipher cipher = CIPHER.withAssociatedData("user:42".getBytes(StandardCharsets.UTF_8));
        CipherText cipherText = cipher.encrypt(PLAIN_TEXT, before);

        assertThat(cipher.decrypt(cipherText, after)).isEqualTo(PLAIN_TEXT);
        assertThatThrownBy(() -> CIPHER.decrypt(cipherText, after)).isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void onlyDataThatDoesNotUseTheCurrentKeyNeedsReencryption() throws Exception {
        assertThat(after.needsReencryption(CIPHER.encrypt(PLAIN_TEXT, after))).isFalse();
        assertThat(after.needsReencryption(CIPHER.encrypt(PLAIN_TEXT, before))).isTrue();
        assertThat(after.needsReencryption(CIPHER.encrypt(PLAIN_TEXT, newKey))).isTrue();
        assertThat(after.needsReencryption(CIPHER.encrypt(BYTES, after))).isFalse();
        assertThat(after.needsReencryption(CIPHER.encrypt(BYTES, before))).isTrue();
        assertThat(after.needsReencryption(CIPHER.encrypt(BYTES, newKey))).isTrue();
    }

    @Test
    void keyIdTellsWhichKeyTheDataUses() throws Exception {
        assertThat(KeyRing.keyIdOf(CIPHER.encrypt(PLAIN_TEXT, before))).contains(before.currentId());
        assertThat(KeyRing.keyIdOf(CIPHER.encrypt(PLAIN_TEXT, after))).contains(after.currentId());
        assertThat(KeyRing.keyIdOf(CIPHER.encrypt(BYTES, before))).contains(before.currentId());
        assertThat(KeyRing.keyIdOf(CIPHER.encrypt(BYTES, after))).contains(after.currentId());
    }

    /** Text from a database can have a line break at the end, which is also ignored when it is decrypted. */
    @Test
    void keyIdIgnoresSurroundingWhitespace() throws Exception {
        String value = CIPHER.encrypt(PLAIN_TEXT, before).getValue();

        assertThat(KeyRing.keyIdOf(new CipherText(" " + value + "\n"))).contains(before.currentId());
    }

    @Test
    void dataEncryptedWithoutAKeyRingHasNoKeyId() throws Exception {
        assertThat(KeyRing.keyIdOf(CIPHER.encrypt(PLAIN_TEXT, newKey))).isEmpty();
        assertThat(KeyRing.keyIdOf(CIPHER.encrypt(BYTES, newKey))).isEmpty();
    }

    @Test
    void otherDataCannotHaveAKeyId() throws Exception {
        Password password = new Password("password");
        CipherText text = CIPHER.encrypt(PLAIN_TEXT, password);
        byte[] bytes = CIPHER.encrypt(BYTES, password);
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        CIPHER.encrypt(new ByteArrayInputStream(BYTES), stream, before);

        assertThatThrownBy(() -> KeyRing.keyIdOf(text)).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> KeyRing.keyIdOf(bytes)).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> KeyRing.keyIdOf(new CipherText(""))).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> KeyRing.keyIdOf(new byte[0])).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> KeyRing.keyIdOf(stream.toByteArray())).isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void dataForAPasswordDoesNotBelongToAKeyRing() throws Exception {
        CipherText cipherText = CIPHER.encrypt(PLAIN_TEXT, new Password("password"));

        assertThatThrownBy(() -> CIPHER.decrypt(cipherText, after)).isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> after.needsReencryption(cipherText)).isInstanceOf(BadCipherTextException.class);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {"v1.keyid.", "v1.keyid.2026", "v1.keyid.2026.", "v1.keyid..AAAA", "v1.keyid.a\nb.AAAA", "x"})
    void malformedTextIsBadCipherText(String value) {
        assertThatThrownBy(() -> CIPHER.decrypt(new CipherText(value), after))
                .isInstanceOf(BadCipherTextException.class)
                .hasMessage("Unknown cipher text format");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "01", "0101", "010104", "01010432", "010100", "0101ff32303236", "02010432303236"})
    void malformedBytesAreBadCipherText(String hex) throws Exception {
        byte[] data = hex.isEmpty() ? new byte[0] : EncodingUtil.hexDecode(hex);

        assertThatThrownBy(() -> CIPHER.decryptToBytes(data, after)).isInstanceOf(BadCipherTextException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "02", "0201", "020104", "02010432", "020100", "0201ff32303236", "0201043230323600"})
    void malformedStreamsAreBadCipherText(String hex) throws Exception {
        byte[] data = hex.isEmpty() ? new byte[0] : EncodingUtil.hexDecode(hex);

        assertThatThrownBy(() -> decryptStream(data, after)).isInstanceOf(BadCipherTextException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "a.b", "a b", "æ", "a\n"})
    void invalidIdsAreRejected(String id) {
        assertThatThrownBy(() -> KeyRing.of(id, newKey)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> before.withOldKey(id, newKey)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void idHasAtMost64Characters() throws Exception {
        KeyRing longest = KeyRing.of("a".repeat(64), newKey);

        assertThat(CIPHER.decryptToBytes(CIPHER.encrypt(BYTES, longest), longest))
                .isEqualTo(BYTES);
        assertThatThrownBy(() -> KeyRing.of("a".repeat(65), newKey)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void invalidKeysAreRejected() {
        SecretKey hmacKey = KeyGeneratorUtil.generateHmacKey();
        SecretKey wrongLength = new SecretKeySpec(new byte[5], "AES");

        assertThatThrownBy(() -> KeyRing.of("2026", null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> KeyRing.of("2026", hmacKey)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyRing.of("2026", wrongLength)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void anIdCanOnlyBeUsedOnce() {
        assertThatThrownBy(() -> before.withOldKey("2026", newKey)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void withOldKeyDoesNotChangeTheOriginal() throws Exception {
        KeyRing original = KeyRing.of("2027", newKey);
        original.withOldKey("2026", oldKey);
        CipherText cipherText = CIPHER.encrypt(PLAIN_TEXT, before);

        assertThatThrownBy(() -> CIPHER.decrypt(cipherText, original)).isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void toStringHasTheIdsButNotTheKeys() {
        assertThat(after).hasToString("KeyRing(current=2027, old=[2026])");
    }

    private static byte[] encryptStream(byte[] data, KeyRing keys) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        CIPHER.encrypt(new ByteArrayInputStream(data), out, keys);
        return out.toByteArray();
    }

    private static byte[] decryptStream(byte[] data, KeyRing keys) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        CIPHER.decrypt(new ByteArrayInputStream(data), out, keys);
        return out.toByteArray();
    }
}
