package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import io.github.avec112.security.crypto.pq.PostQuantumCipher;
import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Share;
import io.github.avec112.security.crypto.shamir.Shares;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.KeyPair;
import java.util.List;
import javax.crypto.SecretKey;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;

/**
 * Every format rejects the next version, which is not in use, and says that it is the version that is not supported. The table in {@code DEVELOPER.md} has the versions that are
 * taken. When one is added, change the test to the version after it.
 */
class FormatVersionTest {

    private static final String UNKNOWN = "Unknown cipher text format";
    private static final PlainText TEXT = new PlainText("Secret");
    private static final byte[] BYTES = {1, 2, 3};
    private static final AesCipher AES = AesCipher.withDefaults();
    private static final Password PASSWORD = new Password("password");
    private static final SecretKey KEY = KeyGeneratorUtil.generateAesKey();
    private static final KeyRing KEYS = KeyRing.of("2026", KEY);

    interface Decrypt<T> {
        Object decrypt(T data) throws Exception;
    }

    interface Transfer {
        void run(InputStream in, OutputStream out) throws Exception;
    }

    @Test
    void aesText() throws Exception {
        assertNextAesTextRejected(AES.encrypt(TEXT, PASSWORD), data -> AES.decrypt(data, PASSWORD));
        assertNextAesTextRejected(AES.encrypt(TEXT, KEY), data -> AES.decrypt(data, KEY));
        assertNextAesTextRejected(AES.encrypt(TEXT, KEYS), data -> AES.decrypt(data, KEYS));
    }

    /** Version 2 is taken by streams, so the next one is 3. */
    @Test
    void aesBytes() throws Exception {
        assertBytesRejected(3, AES.encrypt(BYTES, PASSWORD), data -> AES.decryptToBytes(data, PASSWORD));
        assertBytesRejected(3, AES.encrypt(BYTES, KEY), data -> AES.decryptToBytes(data, KEY));
        assertBytesRejected(3, AES.encrypt(BYTES, KEYS), data -> AES.decryptToBytes(data, KEYS));
    }

    @Test
    void aesStreams() throws Exception {
        assertNextStreamRejected(
                (in, out) -> AES.encrypt(in, out, PASSWORD), (in, out) -> AES.decrypt(in, out, PASSWORD));
        assertNextStreamRejected((in, out) -> AES.encrypt(in, out, KEY), (in, out) -> AES.decrypt(in, out, KEY));
        assertNextStreamRejected((in, out) -> AES.encrypt(in, out, KEYS), (in, out) -> AES.decrypt(in, out, KEYS));
    }

    @Test
    void rsa() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair2048();

        assertNextTextRejected(
                CryptoUtil.rsaEncrypt(TEXT, keys.getPublic()), data -> CryptoUtil.rsaDecrypt(data, keys.getPrivate()));
    }

    @Test
    void ecies() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEcKeyPair();
        EciesCipher cipher = EciesCipher.withDefaults();

        assertNextTextRejected(cipher.encrypt(TEXT, keys.getPublic()), data -> cipher.decrypt(data, keys.getPrivate()));
        assertBytesRejected(
                2, cipher.encrypt(BYTES, keys.getPublic()), data -> cipher.decryptToBytes(data, keys.getPrivate()));
    }

    @Test
    void postQuantum() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
        PostQuantumCipher cipher = PostQuantumCipher.withDefaults();

        assertNextTextRejected(cipher.encrypt(TEXT, keys.getPublic()), data -> cipher.decrypt(data, keys.getPrivate()));
        assertBytesRejected(
                2, cipher.encrypt(BYTES, keys.getPublic()), data -> cipher.decryptToBytes(data, keys.getPrivate()));
    }

    @Test
    void hybridJson() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair2048();
        String json = CryptoUtil.hybridEncrypt(TEXT, keys.getPublic()).toJson();
        String next = json.replace("\"version\": \"2.0\"", "\"version\": \"3.0\"");

        assertThat(next).isNotEqualTo(json);
        assertThatThrownBy(() -> CryptoUtil.hybridDecrypt(HybridEncryptionResult.fromJson(next), keys.getPrivate()))
                .isInstanceOf(BadCipherTextException.class)
                .hasMessage(notSupported("3.0"));
    }

    /** A newer version can have other parts, so the version must be reported before the parts that are missing. */
    @Test
    void hybridJsonWithOtherParts() {
        for (String parts : List.of("", ", \"aesKeySize\": \"BIT_512\"", ", \"parts\": [1]")) {
            assertThatThrownBy(() -> HybridEncryptionResult.fromJson("{\"version\": \"3.0\"" + parts + "}"))
                    .isInstanceOf(BadCipherTextException.class)
                    .hasMessage(notSupported("3.0"));
        }
    }

    @Test
    void hybridJsonWithDamagedVersion() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateRsaKeyPair2048();
        String json = CryptoUtil.hybridEncrypt(TEXT, keys.getPublic()).toJson();

        for (String version : List.of("2", "x.0", "2.0 ", "99999.0")) {
            HybridEncryptionResult damaged =
                    HybridEncryptionResult.fromJson(json.replace("\"2.0\"", "\"" + version + "\""));
            assertThatThrownBy(() -> CryptoUtil.hybridDecrypt(damaged, keys.getPrivate()))
                    .isInstanceOf(BadCipherTextException.class)
                    .hasMessage("Unknown version of the encrypted data: " + version);
        }
    }

    @Test
    void textThatIsNotAVersion() {
        for (String value : List.of(
                "v2.", "v2", "v0.AAAA", "v02.AAAA", "v-2.AAAA", "V2.AAAA", "vx.AAAA", "v1000.AAAA", "2.AAAA", "AAAA")) {
            assertUnknown(() -> AES.decrypt(new CipherText(value), PASSWORD));
            assertUnknown(() -> AES.decrypt(new CipherText(value), KEY));
            assertUnknown(() -> AES.decrypt(new CipherText(value), KEYS));
            assertThatThrownBy(() -> Shamir.getShareMetadata(new Share(value)))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("Invalid share format");
        }
    }

    /** Such as text and other files, which can start with any byte from 9. */
    @Test
    void bytesThatAreNotAVersion() {
        for (int first : new int[] {0, 9, '\n', 'v', 0x80, 0xff}) {
            byte[] data = withVersion(first, new byte[100]);
            assertUnknown(() -> AES.decryptToBytes(data, PASSWORD));
            assertUnknown(() -> AES.decryptToBytes(data, KEY));
            assertUnknown(() -> AES.decryptToBytes(data, KEYS));
            assertUnknown(() -> transfer((in, out) -> AES.decrypt(in, out, PASSWORD), data));
            assertUnknown(() -> transfer((in, out) -> AES.decrypt(in, out, KEY), data));
            assertUnknown(() -> transfer((in, out) -> AES.decrypt(in, out, KEYS), data));
        }
        assertUnknown(() -> AES.decryptToBytes(new byte[0], KEY));
    }

    /** Both versions are supported, but by other methods. */
    @Test
    void aesBytesAndStreamsMixedUp() throws Exception {
        byte[] bytes = AES.encrypt(BYTES, KEY);
        byte[] stream = transfer((in, out) -> AES.encrypt(in, out, KEY), BYTES);

        assertUnknown(() -> AES.decryptToBytes(stream, KEY));
        assertUnknown(() -> transfer((in, out) -> AES.decrypt(in, out, KEY), bytes));
    }

    @Test
    void shamirShares() {
        Shares shares = Shamir.splitSecret(new Secret("Secret"), 2, 2);
        Share first = nextVersion(shares.get(0));
        Share second = nextVersion(shares.get(1));

        assertThatThrownBy(() -> Shamir.combineShares(first, second))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(notSupported("2"));
        assertThatThrownBy(() -> Shamir.getShareMetadata(first))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(notSupported("2"));
    }

    private static Share nextVersion(Share share) {
        return new Share(nextVersion(share.getValue()));
    }

    private static String nextVersion(String value) {
        assertThat(value).startsWith("v1.");
        return "v2." + value.substring("v1.".length());
    }

    /** Version 2 is skipped, so that 3 will mean the same for text and bytes. */
    private static void assertNextAesTextRejected(CipherText valid, Decrypt<CipherText> method) throws Exception {
        assertNextTextRejected(valid, method);
        assertNotSupported(
                3, () -> method.decrypt(new CipherText(valid.getValue().replaceFirst("v1", "v3"))));
    }

    private static void assertNextTextRejected(CipherText valid, Decrypt<CipherText> method) throws Exception {
        assertThat(method.decrypt(valid)).isEqualTo(TEXT);
        assertNotSupported(2, () -> method.decrypt(new CipherText(nextVersion(valid.getValue()))));
    }

    private static void assertBytesRejected(int nextVersion, byte[] valid, Decrypt<byte[]> method) throws Exception {
        assertThat(method.decrypt(valid)).isEqualTo(BYTES);
        assertNotSupported(nextVersion, () -> method.decrypt(withVersion(nextVersion, valid)));
    }

    private static void assertNextStreamRejected(Transfer encrypt, Transfer decrypt) throws Exception {
        byte[] valid = transfer(encrypt, BYTES);

        assertThat(transfer(decrypt, valid)).isEqualTo(BYTES);
        assertNotSupported(3, () -> transfer(decrypt, withVersion(3, valid)));
    }

    private static byte[] transfer(Transfer method, byte[] data) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        method.run(new ByteArrayInputStream(data), out);
        return out.toByteArray();
    }

    private static byte[] withVersion(int version, byte[] data) {
        byte[] changed = data.clone();
        changed[0] = (byte) version;
        return changed;
    }

    private static String notSupported(String version) {
        return "Version " + version + " is not supported by this version of the library";
    }

    private static void assertNotSupported(int version, ThrowingCallable method) {
        assertThatThrownBy(method)
                .isInstanceOf(BadCipherTextException.class)
                .hasMessage(notSupported(String.valueOf(version)));
    }

    private static void assertUnknown(ThrowingCallable method) {
        assertThatThrownBy(method).isInstanceOf(BadCipherTextException.class).hasMessage(UNKNOWN);
    }
}
