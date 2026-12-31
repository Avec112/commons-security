package io.github.avec112.security.fuzz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import io.github.avec112.security.crypto.pq.PostQuantumCipher;
import io.github.avec112.security.crypto.shamir.Share;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.PemBlock;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Properties;
import java.util.Random;
import java.util.function.Supplier;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Damaged data must give the documented exceptions, and never other data. The changes are random, so each run tests
 * something new. A failure says which seed to use to repeat it: {@code -Dfuzz.seed=<seed>}. Use {@code -Dfuzz.factor=100}
 * to search for longer.
 *
 * <p>The valid data is the fixed samples, since a seed would otherwise not give the same data each time.</p>
 */
class DamagedDataTest {

    private static final long SEED = Long.getLong("fuzz.seed", new Random().nextLong());
    private static final int FACTOR = Integer.getInteger("fuzz.factor", 1);

    private static final int ROUNDS = 2000;
    private static final int SLOW_ROUNDS = 500;
    private static final int PASSWORD_ROUNDS = 20; // deriving a key from a password is slow on purpose

    private static final Password PASSWORD = new Password("Passord123æøå");
    private static final Properties SAMPLES = new Properties();

    @TempDir
    private Path directory;

    @BeforeAll
    static void loadSamples() throws IOException {
        for (String version : List.of("0.10.0", "0.13.0")) {
            try (InputStream input =
                    DamagedDataTest.class.getResourceAsStream("/compatibility/" + version + ".properties")) {
                SAMPLES.load(input);
            }
        }
    }

    @Test
    void aesWithPassword() throws Exception {
        decryptText("aes.256", PASSWORD_ROUNDS, text -> CryptoUtil.aesDecrypt(new CipherText(text), PASSWORD)
                .getValue());
        decryptBytes(
                "aes.bytes", PASSWORD_ROUNDS, data -> AesCipher.withDefaults().decryptToBytes(data, PASSWORD));
    }

    @Test
    void aesWithKey() throws Exception {
        SecretKey key = aesKey();

        decryptText("aes.key", ROUNDS, text -> CryptoUtil.aesDecrypt(new CipherText(text), key)
                .getValue());
        decryptBytes("aes.key.bytes", ROUNDS, data -> CryptoUtil.aesDecryptToBytes(data, key));
    }

    @Test
    void aesWithKeyRing() throws Exception {
        KeyRing keys = KeyRing.of("2026", aesKey());

        decryptText("aes.keyid", ROUNDS, text -> CryptoUtil.aesDecrypt(new CipherText(text), keys)
                .getValue());
        decryptBytes("aes.keyid.bytes", ROUNDS, data -> CryptoUtil.aesDecryptToBytes(data, keys));
    }

    @Test
    void aesStreams() throws Exception {
        SecretKey key = aesKey();
        KeyRing keys = KeyRing.of("2026", key);
        AesCipher cipher = AesCipher.withDefaults();

        decryptBytes("aes.stream.key", ROUNDS, data -> decrypt(data, (in, out) -> cipher.decrypt(in, out, key)));
        decryptBytes("aes.keyid.stream", ROUNDS, data -> decrypt(data, (in, out) -> cipher.decrypt(in, out, keys)));
        decryptBytes(
                "aes.stream.password",
                PASSWORD_ROUNDS,
                data -> decrypt(data, (in, out) -> cipher.decrypt(in, out, PASSWORD)));
    }

    @Test
    void rsa() throws Exception {
        PrivateKey key = privateKey("rsa");

        decryptText("rsa.encrypted", SLOW_ROUNDS, text -> CryptoUtil.rsaDecrypt(new CipherText(text), key)
                .getValue());
        // Most changes to the text are not valid Base64, so the bytes are changed too
        byte[] data = EncodingUtil.base64Decode(sample("rsa.encrypted").substring("v1.".length()));
        String expected = CryptoUtil.rsaDecrypt(new CipherText(sample("rsa.encrypted")), key)
                .getValue();
        forChangesTo(
                data,
                SLOW_ROUNDS,
                changed -> {
                    CipherText cipherText = new CipherText("v1." + base64(changed));
                    assertThat(CryptoUtil.rsaDecrypt(cipherText, key).getValue())
                            .isEqualTo(expected);
                },
                BadCipherTextException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"secp256r1", "secp384r1", "secp521r1"})
    void ecies(String curve) throws Exception {
        PrivateKey key = privateKey(curve);

        decryptText(curve + ".encrypted", SLOW_ROUNDS, text -> CryptoUtil.eciesDecrypt(new CipherText(text), key)
                .getValue());
    }

    @Test
    void eciesBytes() throws Exception {
        PrivateKey key = privateKey("secp256r1");

        decryptBytes(
                "ecies.bytes", SLOW_ROUNDS, data -> EciesCipher.withDefaults().decryptToBytes(data, key));
    }

    @Test
    void postQuantum() throws Exception {
        PrivateKey key = privateKey("pq");

        decryptText("pq.encrypted", SLOW_ROUNDS, text -> CryptoUtil.postQuantumDecrypt(new CipherText(text), key)
                .getValue());
        decryptBytes("pq.bytes", SLOW_ROUNDS, data -> PostQuantumCipher.withDefaults()
                .decryptToBytes(data, key));
    }

    @Test
    void hybridJson() throws Exception {
        PrivateKey key = privateKey("rsa");

        decryptText("hybrid.256", ROUNDS, json -> HybridCipher.withDefaults()
                .decrypt(HybridEncryptionResult.fromJson(json), key)
                .getValue());
    }

    @Test
    void shamirShares() throws Exception {
        Share second = new Share(sample("shamir.v1.3"));
        Share third = new Share(sample("shamir.v1.5"));
        String secret = CryptoUtil.combineShares(new Share(sample("shamir.v1.1")), second, third)
                .getValue();
        Check<String> combine = text -> {
            Share damaged = new Share(text);
            assertThat(CryptoUtil.combineShares(damaged, second, third).getValue())
                    .isEqualTo(secret);
        };

        forChangesTo(sample("shamir.v1.1"), ROUNDS, combine, IllegalArgumentException.class);
        byte[] content = EncodingUtil.base64Decode(sample("shamir.v1.1").substring("v1.".length()));
        forChangesTo(content, ROUNDS, data -> combine.accept("v1." + base64(data)), IllegalArgumentException.class);
    }

    /** Shares that are all cut off at the same place still look like they belong together. */
    @Test
    void shamirSharesWithTheSameLength() throws Exception {
        List<byte[]> contents = List.of("shamir.v1.1", "shamir.v1.3", "shamir.v1.5").stream()
                .map(name -> EncodingUtil.base64Decode(sample(name).substring("v1.".length())))
                .toList();
        byte[] first = contents.get(0);

        for (int i = 0; i < first.length; i++) {
            int length = i;
            Share[] shares = contents.stream()
                    .map(content -> share(Arrays.copyOf(content, length)))
                    .toArray(Share[]::new);
            assertThatThrownBy(() -> CryptoUtil.combineShares(shares))
                    .as("length %d", length)
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"rsa", "secp256r1", "secp384r1", "secp521r1", "ed25519", "pq", "pqSign", "mlDsa87"})
    void privateAndPublicKeys(String name) throws Exception {
        String privatePem = sample(name + ".privateKey");
        String publicPem = sample(name + ".publicKey");

        // Keys are not authenticated, so a changed one can be loaded as another key
        forChangesTo(privatePem, SLOW_ROUNDS, KeyStorageUtil::privateKeyFromPem, GeneralSecurityException.class);
        forChangesTo(publicPem, SLOW_ROUNDS, KeyStorageUtil::publicKeyFromPem, GeneralSecurityException.class);
        forChangesTo(
                PemBlock.parse(privatePem).content(),
                SLOW_ROUNDS,
                data -> KeyStorageUtil.privateKeyFromPem(pem(data, "PRIVATE KEY")),
                GeneralSecurityException.class);
        forChangesTo(
                PemBlock.parse(publicPem).content(),
                SLOW_ROUNDS,
                data -> KeyStorageUtil.publicKeyFromPem(pem(data, "PUBLIC KEY")),
                GeneralSecurityException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"rsa", "secp256r1", "ed25519", "pq", "pqSign", "mlDsa87"})
    void keysForOneAlgorithm(String name) throws Exception {
        KeyAlgorithm algorithm =
                switch (name) {
                    case "rsa" -> KeyAlgorithm.RSA;
                    case "ed25519" -> KeyAlgorithm.ED25519;
                    case "pq" -> KeyAlgorithm.X_WING;
                    case "pqSign" -> KeyAlgorithm.ML_DSA_65_ED25519;
                    case "mlDsa87" -> KeyAlgorithm.ML_DSA_87;
                    default -> KeyAlgorithm.EC;
                };
        Path file = directory.resolve("key.pem");

        forChangesTo(
                PemBlock.parse(sample(name + ".privateKey")).content(),
                SLOW_ROUNDS,
                data -> KeyStorageUtil.loadPrivateKey(Files.writeString(file, pem(data, "PRIVATE KEY")), algorithm),
                GeneralSecurityException.class);
        forChangesTo(
                PemBlock.parse(sample(name + ".publicKey")).content(),
                SLOW_ROUNDS,
                data -> KeyStorageUtil.publicKeyFromBase64(base64(data), algorithm),
                GeneralSecurityException.class);
    }

    /** Whoever makes the signature, the JDK or BouncyCastle, a changed one is not valid. It is never another exception. */
    @ParameterizedTest
    @ValueSource(strings = {"pqSign", "mlDsa87"})
    void postQuantumSignatures(String name) throws Exception {
        PublicKey key = KeyStorageUtil.publicKeyFromPem(sample(name + ".publicKey"));
        byte[] signature = EncodingUtil.base64Decode(sample(name + ".signature"));
        assertThat(CryptoUtil.verify(signature, "Compatible æøå", key)).isTrue();

        forChangesTo(
                signature,
                SLOW_ROUNDS,
                data -> assertThat(CryptoUtil.verify(data, "Compatible æøå", key))
                        .isEqualTo(Arrays.equals(data, signature)),
                SignatureException.class);
    }

    @Test
    void encryptedPrivateKey() throws Exception {
        String pem = sample("secp256r1.encryptedPrivateKey");

        forChangesTo(
                pem,
                PASSWORD_ROUNDS,
                text -> KeyStorageUtil.privateKeyFromPem(text, PASSWORD),
                GeneralSecurityException.class);
        forChangesTo(
                PemBlock.parse(pem).content(),
                PASSWORD_ROUNDS,
                data -> KeyStorageUtil.privateKeyFromPem(pem(data, "ENCRYPTED PRIVATE KEY"), PASSWORD),
                GeneralSecurityException.class);
    }

    /** The key has no checksum, so a changed file can be loaded as another key, but only if it is valid Base64. */
    @Test
    void aesKeyFile() throws Exception {
        Path file = directory.resolve("aes.key");

        // Bytes and not text, so that the file can also be invalid UTF-8
        forChangesTo(
                sample("aesKey.plain").getBytes(StandardCharsets.UTF_8),
                SLOW_ROUNDS,
                data -> {
                    SecretKey key = KeyStorageUtil.loadAesKey(Files.write(file, data));
                    String text = new String(data, StandardCharsets.UTF_8);
                    assertThat(EncodingUtil.base64Encode(key.getEncoded())).isEqualTo(text.replaceAll("\\s", ""));
                },
                InvalidKeySpecException.class);
    }

    private static void decryptText(String name, int rounds, Decryption<String> decryption) throws Exception {
        String valid = sample(name);
        String expected = decryption.apply(valid);

        forChangesTo(
                valid,
                rounds,
                text -> {
                    if (!text.isBlank()) { // has its own exception
                        assertThat(decryption.apply(text)).isEqualTo(expected);
                    }
                },
                BadCipherTextException.class);
    }

    private static void decryptBytes(String name, int rounds, Decryption<byte[]> decryption) throws Exception {
        byte[] valid = EncodingUtil.base64Decode(sample(name));
        byte[] expected = decryption.apply(valid);

        forChangesTo(
                valid,
                rounds,
                data -> assertThat(decryption.apply(data)).isEqualTo(expected),
                BadCipherTextException.class);
    }

    private static byte[] decrypt(byte[] data, StreamDecryption decryption) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        decryption.accept(new ByteArrayInputStream(data), out);
        return out.toByteArray();
    }

    private static void forChangesTo(
            String valid, int rounds, Check<String> check, Class<? extends Exception> documented) {
        Mutator mutator = new Mutator(SEED);
        for (int i = 0; i < rounds * FACTOR; i++) {
            String changed = mutator.change(valid);
            run(
                    check,
                    changed,
                    documented,
                    () -> "text (as Base64) " + base64(changed.getBytes(StandardCharsets.UTF_8)));
        }
    }

    private static void forChangesTo(
            byte[] valid, int rounds, Check<byte[]> check, Class<? extends Exception> documented) {
        Mutator mutator = new Mutator(SEED);
        for (int i = 0; i < rounds * FACTOR; i++) {
            byte[] changed = mutator.change(valid);
            run(check, changed, documented, () -> "bytes " + base64(changed));
        }
    }

    private static <T> void run(
            Check<T> check, T changed, Class<? extends Exception> documented, Supplier<String> description) {
        try {
            check.accept(changed);
        } catch (Throwable e) {
            if (!documented.isInstance(e)) {
                throw new AssertionError(
                        "Not " + documented.getSimpleName() + ", but " + e + " for the " + description.get()
                                + ". Repeat with -Dfuzz.seed=" + SEED,
                        e);
            }
        }
    }

    /** Unlike the method in the library, this accepts empty data. */
    private static String base64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }

    private static String pem(byte[] data, String label) {
        return "-----BEGIN " + label + "-----\n" + base64(data) + "\n-----END " + label + "-----\n";
    }

    private static Share share(byte[] content) {
        return new Share("v1." + base64(content));
    }

    private static SecretKey aesKey() {
        return new SecretKeySpec(EncodingUtil.base64Decode(sample("aesKey.plain")), "AES");
    }

    private static PrivateKey privateKey(String name) throws GeneralSecurityException {
        return KeyStorageUtil.privateKeyFromPem(sample(name + ".privateKey"));
    }

    private static String sample(String name) {
        String value = SAMPLES.getProperty(name);
        assertThat(value).as("sample %s", name).isNotNull();
        return value;
    }

    private interface Check<T> {
        void accept(T changed) throws Exception;
    }

    private interface Decryption<T> {
        T apply(T encrypted) throws Exception;
    }

    private interface StreamDecryption {
        void accept(InputStream in, OutputStream out) throws Exception;
    }
}
