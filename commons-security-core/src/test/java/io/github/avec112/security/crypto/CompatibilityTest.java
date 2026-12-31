package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.domain.RecoveryCode;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import io.github.avec112.security.crypto.pq.PostQuantumCipher;
import io.github.avec112.security.crypto.shamir.Share;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Base64;
import java.util.List;
import java.util.Properties;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Everything created by 0.10.0 or later must remain readable. The samples in {@code compatibility/} were created once
 * and must never be regenerated after the release. If a test here fails, existing data has become unreadable. Give the
 * new format a new version instead, keep reading the old one, and add samples for the new version.
 */
class CompatibilityTest {

    private static final String TEXT = "Compatible æøå";
    private static final PlainText PLAIN_TEXT = new PlainText(TEXT);
    private static final byte[] BYTES = {0, -1, 127, -128, 0};
    private static final Password PASSWORD = new Password("Passord123æøå");

    private static final Properties SAMPLES = new Properties();

    @TempDir
    private Path directory;

    @BeforeAll
    static void loadSamples() throws IOException {
        for (String version : List.of("0.10.0", "0.12.0", "0.12.0-large-shares", "0.13.0", "old-uses")) {
            try (InputStream input =
                    CompatibilityTest.class.getResourceAsStream("/compatibility/" + version + ".properties")) {
                SAMPLES.load(input);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"aes.128", "aes.192", "aes.256"})
    void aes(String name) throws Exception {
        assertThat(CryptoUtil.aesDecrypt(new CipherText(sample(name)), PASSWORD))
                .isEqualTo(PLAIN_TEXT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"hybrid.128", "hybrid.192", "hybrid.256"})
    void hybrid(String name) throws Exception {
        HybridEncryptionResult result = HybridEncryptionResult.fromJson(sample(name));

        assertThat(CryptoUtil.hybridDecrypt(result, privateKey("rsa", KeyAlgorithm.RSA)))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void rsa() throws Exception {
        assertThat(CryptoUtil.rsaDecrypt(new CipherText(sample("rsa.encrypted")), privateKey("rsa", KeyAlgorithm.RSA)))
                .isEqualTo(PLAIN_TEXT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"secp256r1", "secp384r1", "secp521r1"})
    void ecies(String curve) throws Exception {
        assertThat(CryptoUtil.eciesDecrypt(
                        new CipherText(sample(curve + ".encrypted")), privateKey(curve, KeyAlgorithm.EC)))
                .isEqualTo(PLAIN_TEXT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"secp256r1", "secp384r1", "secp521r1"})
    void ecdsaSignature(String curve) throws Exception {
        assertThat(SignatureUtil.verifyEcdsa(signature(curve), TEXT, publicKey(curve, KeyAlgorithm.EC)))
                .isTrue();
    }

    @Test
    void ed25519Signature() throws Exception {
        assertThat(SignatureUtil.verifyEd25519(signature("ed25519"), TEXT, publicKey("ed25519", KeyAlgorithm.ED25519)))
                .isTrue();
    }

    /** The only sample that uses the Ed25519 private key file. Ed25519 signatures are deterministic. */
    @Test
    void ed25519PrivateKeyFile() throws Exception {
        assertThat(SignatureUtil.signEd25519(TEXT, privateKey("ed25519", KeyAlgorithm.ED25519)))
                .isEqualTo(signature("ed25519"));
    }

    @Test
    void rsaSignature() throws Exception {
        assertThat(CryptoUtil.verify(signature("rsa"), TEXT, publicKey("rsa", KeyAlgorithm.RSA)))
                .isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"password.argon2", "password.bcrypt", "password.scrypt", "password.pbkdf2"})
    void encodedPassword(String name) {
        assertThat(CryptoUtil.matchesPassword(PASSWORD, sample(name))).isTrue();
    }

    @Test
    void aesKeyFiles() throws Exception {
        byte[] plain = KeyStorageUtil.loadAesKey(file("aesKey.plain")).getEncoded();
        byte[] encrypted = KeyStorageUtil.loadAesKeyEncrypted(file("aesKey.encrypted"), PASSWORD)
                .getEncoded();

        assertThat(plain).hasSize(32).isEqualTo(encrypted);
    }

    @Test
    void shamirShares() {
        assertThat(CryptoUtil.combineShares(
                                new Share(sample("shamir.v1.1")),
                                new Share(sample("shamir.v1.3")),
                                new Share(sample("shamir.v1.5")))
                        .getValue())
                .isEqualTo(TEXT);
    }

    /** 0.12.0 split 65534 bytes at a time, and later versions split fewer. */
    @Test
    void shamirSharesOfALongSecret() {
        byte[] secret = new byte[70_000];
        for (int i = 0; i < secret.length; i++) {
            secret[i] = (byte) (i % 251);
        }

        assertThat(CryptoUtil.combineSharesToBytes(
                        new Share(sample("shamir.v1.large.1")), new Share(sample("shamir.v1.large.3"))))
                .isEqualTo(secret);
    }

    /** People have the codes on paper. */
    @Test
    void recoveryCode() throws Exception {
        RecoveryCode code = RecoveryCode.parse(sample("recoveryCode"));

        assertThat(code.getValue()).isEqualTo(sample("recoveryCode"));
        assertThat(CryptoUtil.aesDecrypt(new CipherText(sample("recoveryCode.aes")), code.toPassword()))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void digest() throws Exception {
        assertThat(CryptoUtil.hexDigest(TEXT)).isEqualTo(sample("digest"));
    }

    private PrivateKey privateKey(String name, KeyAlgorithm algorithm) throws Exception {
        return KeyStorageUtil.loadPrivateKey(file(name + ".privateKey"), algorithm);
    }

    private PublicKey publicKey(String name, KeyAlgorithm algorithm) throws Exception {
        return KeyStorageUtil.loadPublicKey(file(name + ".publicKey"), algorithm);
    }

    /** Writes the sample to a file, so that the key files are read the same way as by users. */
    private Path file(String name) throws IOException {
        return Files.writeString(directory.resolve(name), sample(name));
    }

    private static byte[] signature(String name) {
        return Base64.getDecoder().decode(sample(name + ".signature"));
    }

    private static String sample(String name) {
        String value = SAMPLES.getProperty(name);
        assertThat(value).as("sample %s", name).isNotNull();
        return value;
    }

    @Test
    void aesBytes() throws Exception {
        assertThat(AesCipher.withDefaults().decryptToBytes(bytes("aes.bytes"), PASSWORD))
                .isEqualTo(BYTES);
    }

    @Test
    void hybridBytes() throws Exception {
        HybridEncryptionResult result = HybridEncryptionResult.fromJson(sample("hybrid.bytes"));

        assertThat(HybridCipher.withDefaults().decryptToBytes(result, privateKey("rsa", KeyAlgorithm.RSA)))
                .isEqualTo(BYTES);
    }

    @Test
    void eciesBytes() throws Exception {
        assertThat(EciesCipher.withDefaults()
                        .decryptToBytes(bytes("ecies.bytes"), privateKey("secp256r1", KeyAlgorithm.EC)))
                .isEqualTo(BYTES);
    }

    @Test
    void encryptedPrivateKeyFile() throws Exception {
        Path file = file("secp256r1.encryptedPrivateKey");

        assertThat(KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD, KeyAlgorithm.EC))
                .isEqualTo(privateKey("secp256r1", KeyAlgorithm.EC));
    }

    private static byte[] bytes(String name) {
        return Base64.getDecoder().decode(sample(name));
    }

    @Test
    void aesWithKey() throws Exception {
        assertThat(CryptoUtil.aesDecrypt(new CipherText(sample("aes.key")), aesKey()))
                .isEqualTo(PLAIN_TEXT);
        assertThat(AesCipher.withDefaults().decryptToBytes(bytes("aes.key.bytes"), aesKey()))
                .isEqualTo(BYTES);
    }

    @Test
    void aesStreams() throws Exception {
        ByteArrayOutputStream withKey = new ByteArrayOutputStream();
        ByteArrayOutputStream withPassword = new ByteArrayOutputStream();

        AesCipher.withDefaults().decrypt(new ByteArrayInputStream(bytes("aes.stream.key")), withKey, aesKey());
        AesCipher.withDefaults()
                .decrypt(new ByteArrayInputStream(bytes("aes.stream.password")), withPassword, PASSWORD);

        assertThat(withKey.toByteArray()).isEqualTo(BYTES);
        assertThat(withPassword.toByteArray()).isEqualTo(BYTES);
    }

    @Test
    void aesWithKeyRing() throws Exception {
        KeyRing keys = KeyRing.of("2026", aesKey());
        ByteArrayOutputStream stream = new ByteArrayOutputStream();

        AesCipher.withDefaults().decrypt(new ByteArrayInputStream(bytes("aes.keyid.stream")), stream, keys);

        assertThat(CryptoUtil.aesDecrypt(new CipherText(sample("aes.keyid")), keys))
                .isEqualTo(PLAIN_TEXT);
        assertThat(CryptoUtil.aesDecryptToBytes(bytes("aes.keyid.bytes"), keys)).isEqualTo(BYTES);
        assertThat(stream.toByteArray()).isEqualTo(BYTES);
    }

    @Test
    void associatedData() throws Exception {
        byte[] context = "context æøå".getBytes(StandardCharsets.UTF_8);
        HybridEncryptionResult hybrid = HybridEncryptionResult.fromJson(sample("associatedData.hybrid"));

        assertThat(AesCipher.withDefaults()
                        .withAssociatedData(context)
                        .decrypt(new CipherText(sample("associatedData.aes")), aesKey()))
                .isEqualTo(PLAIN_TEXT);
        assertThat(EciesCipher.withDefaults()
                        .withAssociatedData(context)
                        .decrypt(
                                new CipherText(sample("associatedData.ecies")),
                                privateKey("secp256r1", KeyAlgorithm.EC)))
                .isEqualTo(PLAIN_TEXT);
        assertThat(HybridCipher.withDefaults()
                        .withAssociatedData(context)
                        .decrypt(hybrid, privateKey("rsa", KeyAlgorithm.RSA)))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void postQuantumEncryption() throws Exception {
        PrivateKey privateKey = privateKey("pq", KeyAlgorithm.X_WING);

        assertThat(CryptoUtil.postQuantumDecrypt(new CipherText(sample("pq.encrypted")), privateKey))
                .isEqualTo(PLAIN_TEXT);
        assertThat(PostQuantumCipher.withDefaults().decryptToBytes(bytes("pq.bytes"), privateKey))
                .isEqualTo(BYTES);
        assertThat(PostQuantumCipher.withDefaults()
                        .withAssociatedData("context æøå".getBytes(StandardCharsets.UTF_8))
                        .decrypt(new CipherText(sample("associatedData.pq")), privateKey))
                .isEqualTo(PLAIN_TEXT);
    }

    @Test
    void postQuantumSignature() throws Exception {
        assertThat(CryptoUtil.verify(signature("pqSign"), TEXT, publicKey("pqSign", KeyAlgorithm.ML_DSA_65_ED25519)))
                .isTrue();
    }

    @Test
    void mlDsa87() throws Exception {
        PublicKey publicKey = publicKey("mlDsa87", KeyAlgorithm.ML_DSA_87);
        PrivateKey privateKey = privateKey("mlDsa87", KeyAlgorithm.ML_DSA_87);

        assertThat(CryptoUtil.verify(signature("mlDsa87"), TEXT, publicKey)).isTrue();
        assertThat(CryptoUtil.verify(CryptoUtil.sign(TEXT, privateKey), TEXT, publicKey))
                .isTrue();
        assertThat(KeyStorageUtil.loadPrivateKeyEncrypted(
                        file("mlDsa87.encryptedPrivateKey"), PASSWORD, KeyAlgorithm.ML_DSA_87))
                .isEqualTo(privateKey);
    }

    /** The private key and public key files must still belong together. */
    @Test
    void postQuantumKeyFiles() throws Exception {
        CipherText encrypted = CryptoUtil.postQuantumEncrypt(PLAIN_TEXT, publicKey("pq", KeyAlgorithm.X_WING));
        byte[] signature = CryptoUtil.sign(TEXT, privateKey("pqSign", KeyAlgorithm.ML_DSA_65_ED25519));

        assertThat(CryptoUtil.postQuantumDecrypt(encrypted, privateKey("pq", KeyAlgorithm.X_WING)))
                .isEqualTo(PLAIN_TEXT);
        assertThat(CryptoUtil.verify(signature, TEXT, publicKey("pqSign", KeyAlgorithm.ML_DSA_65_ED25519)))
                .isTrue();
    }

    @Test
    void hmac() throws Exception {
        assertThat(CryptoUtil.verifyHmac(bytes("hmac"), TEXT, aesKey())).isTrue();
        SecretKey aesKey = aesKey();
        assertThatThrownBy(() -> CryptoUtil.hmac(TEXT, aesKey)).isInstanceOf(InvalidKeyException.class);
    }

    /** Such keys can only be used for data that already exists. */
    @Test
    void weakRsaKeysOnlyVerifyAndDecrypt() throws Exception {
        PrivateKey privateKey = privateKey("rsa1024", KeyAlgorithm.RSA);
        PublicKey publicKey = publicKey("rsa1024", KeyAlgorithm.RSA);

        assertThat(CryptoUtil.verify(signature("rsa1024"), TEXT, publicKey)).isTrue();
        assertThat(CryptoUtil.verify(signature("rsa1024"), "other", publicKey)).isFalse();
        assertThat(CryptoUtil.rsaDecrypt(new CipherText(sample("rsa1024.encrypted")), privateKey))
                .isEqualTo(PLAIN_TEXT);
        assertThatThrownBy(() -> CryptoUtil.sign(TEXT, privateKey)).isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> CryptoUtil.rsaEncrypt(PLAIN_TEXT, publicKey))
                .isInstanceOf(BadCipherConfigurationException.class);
        assertThatThrownBy(() -> CryptoUtil.hybridEncrypt(PLAIN_TEXT, publicKey))
                .isInstanceOf(BadCipherConfigurationException.class);
    }

    /** 0.10.0 accepted a key named HmacSHA512, but used HMAC-SHA256. The name is not in the files. */
    @Test
    void hmacFromAKeyWithAnotherName() throws Exception {
        byte[] hmac = bytes("hmacSha512Key.hmac");
        SecretKey plain = KeyStorageUtil.loadHmacKey(file("hmacSha512Key.plain"));
        SecretKey encrypted = KeyStorageUtil.loadHmacKeyEncrypted(file("hmacSha512Key.encrypted"), PASSWORD);
        SecretKey oldKey = new SecretKeySpec(plain.getEncoded(), "HmacSHA512");
        SecretKey renamedKey = new SecretKeySpec(oldKey.getEncoded(), "HmacSHA256");

        assertThat(plain.getAlgorithm()).isEqualTo("HmacSHA256");
        assertThat(CryptoUtil.verifyHmac(hmac, TEXT, plain)).isTrue();
        assertThat(CryptoUtil.verifyHmac(hmac, TEXT, encrypted)).isTrue();
        assertThat(CryptoUtil.verifyHmac(hmac, TEXT, renamedKey)).isTrue();
        assertThatThrownBy(() -> CryptoUtil.verifyHmac(hmac, TEXT, oldKey)).isInstanceOf(InvalidKeyException.class);
    }

    private SecretKey aesKey() throws IOException, GeneralSecurityException {
        return KeyStorageUtil.loadAesKey(file("aesKey.plain"));
    }
}
