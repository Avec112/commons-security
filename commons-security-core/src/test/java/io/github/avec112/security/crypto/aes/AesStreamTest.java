package io.github.avec112.security.crypto.aes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.random.RandomUtil;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Encryption of streams, which are divided into chunks of 64 KiB. */
class AesStreamTest {

    private static final int CHUNK = 64 * 1024;
    private static final int TAG = 16;
    private static final int HEADER = 2 + 16; // version, key size and salt
    private static final AesCipher CIPHER = AesCipher.withDefaults();

    private final SecretKey key = KeyGeneratorUtil.generateAesKey();

    AesStreamTest() throws Exception {}

    @ParameterizedTest
    @ValueSource(ints = {0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 5})
    void decryptsAnyLength(int length) throws Exception {
        byte[] data = new byte[length];
        Arrays.fill(data, (byte) 7);

        byte[] encrypted = encrypt(CIPHER, data);

        int chunks = Math.max(1, (length + CHUNK - 1) / CHUNK);
        assertThat(encrypted).startsWith(2, 0).hasSize(HEADER + length + chunks * TAG);
        assertThat(decrypt(CIPHER, encrypted)).isEqualTo(data);
    }

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void decryptsWithPassword(AesKeySize keySize) throws Exception {
        Password password = new Password("password");
        byte[] data = RandomUtil.randomBytes(CHUNK + 10);
        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
        ByteArrayOutputStream decrypted = new ByteArrayOutputStream();

        CIPHER.withKeySize(keySize).encrypt(new ByteArrayInputStream(data), encrypted, password);
        CIPHER.decrypt(new ByteArrayInputStream(encrypted.toByteArray()), decrypted, password);

        assertThat(encrypted.toByteArray()).startsWith(2, keySize.getKeySize() / 8);
        assertThat(decrypted.toByteArray()).isEqualTo(data);
        assertThatThrownBy(() -> CIPHER.decrypt(
                        new ByteArrayInputStream(encrypted.toByteArray()),
                        new ByteArrayOutputStream(),
                        new Password("wrong")))
                .isInstanceOf(BadCipherTextException.class);
    }

    /** Without this, an attacker could remove the end of a file unnoticed. */
    @Test
    void detectsMissingChunks() throws Exception {
        byte[] encrypted = encrypt(CIPHER, new byte[3 * CHUNK]);

        for (int chunks = 0; chunks < 3; chunks++) {
            byte[] truncated = Arrays.copyOf(encrypted, HEADER + chunks * (CHUNK + TAG));
            assertBadCipherText(truncated);
        }
        assertBadCipherText(Arrays.copyOf(encrypted, encrypted.length - 1));
        assertBadCipherText(Arrays.copyOf(encrypted, 5));
        assertBadCipherText(new byte[0]);
    }

    @Test
    void detectsReorderedChunks() throws Exception {
        byte[] encrypted = encrypt(CIPHER, RandomUtil.randomBytes(3 * CHUNK));
        byte[] swapped = encrypted.clone();
        int length = CHUNK + TAG;
        System.arraycopy(encrypted, HEADER, swapped, HEADER + length, length);
        System.arraycopy(encrypted, HEADER + length, swapped, HEADER, length);

        assertBadCipherText(swapped);
    }

    @Test
    void detectsAppendedData() throws Exception {
        byte[] encrypted = encrypt(CIPHER, new byte[CHUNK]);

        assertBadCipherText(Arrays.copyOf(encrypted, encrypted.length + 1));
        assertBadCipherText(Arrays.copyOf(encrypted, encrypted.length + CHUNK + TAG));
    }

    @Test
    void detectsAlteredHeaderAndData() throws Exception {
        byte[] encrypted = encrypt(CIPHER, new byte[10]);

        for (int i = 0; i < encrypted.length; i++) {
            byte[] altered = encrypted.clone();
            altered[i] ^= 1;
            assertBadCipherText(altered);
        }
    }

    @Test
    void requiresTheSameAssociatedData() throws Exception {
        AesCipher alice = CIPHER.withAssociatedData(new byte[] {1});
        byte[] encrypted = encrypt(alice, new byte[10]);

        assertThat(decrypt(alice, encrypted)).hasSize(10);
        assertBadCipherText(encrypted);
    }

    @Test
    void rejectsKeysThatCannotBeRead() {
        SecretKey hardwareKey = new SecretKey() {
            @Override
            public String getAlgorithm() {
                return "AES";
            }

            @Override
            public String getFormat() {
                return null;
            }

            @Override
            public byte[] getEncoded() {
                return null;
            }
        };

        assertThatThrownBy(() ->
                        CIPHER.encrypt(new ByteArrayInputStream(new byte[1]), new ByteArrayOutputStream(), hardwareKey))
                .isInstanceOf(BadCipherConfigurationException.class);
    }

    /** The key for the stream is derived, so AES itself does not reject these. */
    @ParameterizedTest
    @ValueSource(ints = {1, 5, 15, 17, 31, 33, 64})
    void rejectsInvalidKeyLengthsWhenEncrypting(int length) {
        SecretKey invalid = new SecretKeySpec(new byte[length], "AES");
        ByteArrayInputStream in = new ByteArrayInputStream(new byte[1]);
        ByteArrayOutputStream out = new ByteArrayOutputStream();

        assertThatThrownBy(() -> CIPHER.encrypt(in, out, invalid))
                .isInstanceOf(BadCipherConfigurationException.class)
                .hasMessageContaining("128, 192 or 256 bits");
        assertThat(out.toByteArray()).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void acceptsAllAesKeySizes(AesKeySize keySize) throws Exception {
        SecretKey valid = KeyGeneratorUtil.generateAesKey(keySize);
        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();
        ByteArrayOutputStream decrypted = new ByteArrayOutputStream();

        CIPHER.encrypt(new ByteArrayInputStream(new byte[] {1, 2}), encrypted, valid);
        CIPHER.decrypt(new ByteArrayInputStream(encrypted.toByteArray()), decrypted, valid);

        assertThat(decrypted.toByteArray()).containsExactly(1, 2);
    }

    /** 0.10.0 accepted any key length. The sample was created with it, and must remain readable. */
    @Test
    void decryptsExistingStreamWithInvalidKeyLength() throws Exception {
        byte[] encrypted =
                Base64.getDecoder().decode("AgBbNLgi2tpsoGJKHKo431skq/K52Yy5MlKiet21dKmy2xA5PrZIK8VRSfbDIEo=");
        ByteArrayOutputStream decrypted = new ByteArrayOutputStream();

        CIPHER.decrypt(
                new ByteArrayInputStream(encrypted), decrypted, new SecretKeySpec(new byte[] {1, 2, 3, 4, 5}, "AES"));

        assertThat(decrypted.toString(StandardCharsets.UTF_8)).isEqualTo("existing data");
    }

    /** Decrypts without using the library, since a round trip does not show that the format has changed. */
    @Test
    void hasTheDocumentedFormat() throws Exception {
        byte[] data = RandomUtil.randomBytes(CHUNK + 3);
        byte[] context = {4, 5};
        byte[] encrypted = encrypt(CIPHER.withAssociatedData(context), data);
        byte[] header = Arrays.copyOf(encrypted, HEADER);

        // HKDF (RFC 5869) with HMAC-SHA256
        byte[] pseudoRandomKey = hmac(Arrays.copyOfRange(header, 2, HEADER), key.getEncoded());
        byte[] info = "commons-security AES stream v2\u0001".getBytes(StandardCharsets.US_ASCII);
        SecretKey streamKey = new SecretKeySpec(hmac(pseudoRandomKey, info), "AES");

        byte[] first = open(streamKey, 0, false, header, context, encrypted, HEADER, CHUNK + TAG);
        byte[] last = open(streamKey, 1, true, header, context, encrypted, HEADER + CHUNK + TAG, 3 + TAG);

        assertThat(first).isEqualTo(Arrays.copyOf(data, CHUNK));
        assertThat(last).isEqualTo(Arrays.copyOfRange(data, CHUNK, data.length));
    }

    /** Sockets and others can give less data than asked for, also in the middle of a chunk or the header. */
    @Test
    void acceptsShortReads() throws Exception {
        Password password = new Password("password");
        KeyRing keys = KeyRing.of("id", key);
        byte[] data = RandomUtil.randomBytes(2 * CHUNK + 1);
        ByteArrayOutputStream withKey = new ByteArrayOutputStream();
        ByteArrayOutputStream withPassword = new ByteArrayOutputStream();
        ByteArrayOutputStream withKeyRing = new ByteArrayOutputStream();

        CIPHER.encrypt(shortReads(data), withKey, key);
        CIPHER.encrypt(shortReads(data), withPassword, password);
        CIPHER.encrypt(shortReads(data), withKeyRing, keys);

        assertThat(withKey.toByteArray()).hasSize(HEADER + data.length + 3 * TAG);
        ByteArrayOutputStream decrypted = new ByteArrayOutputStream();
        CIPHER.decrypt(shortReads(withKey.toByteArray()), decrypted, key);
        assertThat(decrypted.toByteArray()).isEqualTo(data);
        decrypted.reset();
        CIPHER.decrypt(shortReads(withPassword.toByteArray()), decrypted, password);
        assertThat(decrypted.toByteArray()).isEqualTo(data);
        decrypted.reset();
        CIPHER.decrypt(shortReads(withKeyRing.toByteArray()), decrypted, keys);
        assertThat(decrypted.toByteArray()).isEqualTo(data);
    }

    /** The key, the plain text and the position are the same, so only the salt separates the streams. */
    @Test
    void detectsChunksFromAnotherStream() throws Exception {
        byte[] data = new byte[3 * CHUNK];
        byte[] encrypted = encrypt(CIPHER, data);
        byte[] other = encrypt(CIPHER, data);

        for (int chunk = 0; chunk < 3; chunk++) {
            byte[] mixed = encrypted.clone();
            System.arraycopy(other, positionOf(chunk), mixed, positionOf(chunk), CHUNK + TAG);
            assertBadCipherText(mixed);
        }
        byte[] otherHeader = encrypted.clone();
        System.arraycopy(other, 0, otherHeader, 0, HEADER);
        assertBadCipherText(otherHeader);
    }

    @Test
    void detectsRepeatedChunks() throws Exception {
        byte[] encrypted = encrypt(CIPHER, new byte[3 * CHUNK]);

        for (int chunk = 0; chunk < 3; chunk++) {
            // The chunk is added once more, and the rest is moved
            byte[] repeated = new byte[encrypted.length + CHUNK + TAG];
            System.arraycopy(encrypted, 0, repeated, 0, positionOf(chunk + 1));
            System.arraycopy(
                    encrypted,
                    positionOf(chunk),
                    repeated,
                    positionOf(chunk + 1),
                    encrypted.length - positionOf(chunk));
            assertBadCipherText(repeated);
        }
        // The chunk replaces the next one, so the length is the same
        byte[] replaced = encrypted.clone();
        System.arraycopy(encrypted, positionOf(0), replaced, positionOf(1), CHUNK + TAG);
        assertBadCipherText(replaced);
    }

    /** What was written before the failure must not look like a complete stream. */
    @ParameterizedTest
    @ValueSource(ints = {0, 10, CHUNK, 2 * CHUNK, 2 * CHUNK + 10})
    void passesOnFailureInTheSourceWhenEncrypting(int length) {
        IOException failure = new IOException("read failed");
        ByteArrayOutputStream encrypted = new ByteArrayOutputStream();

        assertThatThrownBy(() -> CIPHER.encrypt(failsAfter(new byte[length], failure), encrypted, key))
                .isSameAs(failure);

        assertBadCipherText(encrypted.toByteArray());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 5, HEADER, HEADER + CHUNK + TAG, HEADER + 2 * (CHUNK + TAG) + 10})
    void passesOnFailureInTheSourceWhenDecrypting(int length) throws Exception {
        byte[] data = RandomUtil.randomBytes(3 * CHUNK);
        byte[] available = Arrays.copyOf(encrypt(CIPHER, data), length);
        IOException failure = new IOException("read failed");
        ByteArrayOutputStream decrypted = new ByteArrayOutputStream();

        assertThatThrownBy(() -> CIPHER.decrypt(failsAfter(available, failure), decrypted, key))
                .isSameAs(failure);

        assertThat(decrypted.toByteArray()).isEqualTo(Arrays.copyOf(data, decrypted.size()));
    }

    private static int positionOf(int chunk) {
        return HEADER + chunk * (CHUNK + TAG);
    }

    private static InputStream shortReads(byte[] data) {
        return new FilterInputStream(new ByteArrayInputStream(data)) {
            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                return super.read(buffer, offset, Math.min(length, 7));
            }
        };
    }

    private static InputStream failsAfter(byte[] data, IOException failure) {
        InputStream failing = new InputStream() {
            @Override
            public int read() throws IOException {
                throw failure;
            }

            @Override
            public int read(byte[] buffer, int offset, int length) throws IOException {
                throw failure; // the default implementation hides failures after the first byte
            }
        };
        return new SequenceInputStream(new ByteArrayInputStream(data), failing);
    }

    private static byte[] open(
            SecretKey key, int index, boolean last, byte[] header, byte[] context, byte[] data, int offset, int length)
            throws Exception {
        byte[] nonce = ByteBuffer.allocate(12)
                .putInt(7, index)
                .put(11, (byte) (last ? 1 : 0))
                .array();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        cipher.updateAAD(header);
        cipher.updateAAD(context);
        return cipher.doFinal(data, offset, length);
    }

    private static byte[] hmac(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    private void assertBadCipherText(byte[] encrypted) {
        assertThatThrownBy(() -> decrypt(CIPHER, encrypted)).isInstanceOf(BadCipherTextException.class);
    }

    private byte[] encrypt(AesCipher cipher, byte[] data) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cipher.encrypt(new ByteArrayInputStream(data), out, key);
        return out.toByteArray();
    }

    private byte[] decrypt(AesCipher cipher, byte[] data) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        cipher.decrypt(new ByteArrayInputStream(data), out, key);
        return out.toByteArray();
    }
}
