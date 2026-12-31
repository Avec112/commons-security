package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.PemBlock;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Properties;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The JDK decides whether it or BouncyCastle does ML-DSA, so the tests use keys and signatures from both. */
class MlDsa87Test {

    private static final Provider BC = new BouncyCastleProvider();
    private static final Provider JDK = Security.getProvider("SUN");
    private static final String TEXT = "Signed æøå";
    private static final byte[] DATA = TEXT.getBytes(StandardCharsets.UTF_8);
    private static final int SIGNATURE_BYTES = 4627;
    private static final int SEED_KEY_BYTES = 54;

    private static final Properties VECTORS = new Properties();

    private static KeyPair keys;

    @TempDir
    private Path directory;

    @BeforeAll
    static void createKeys() throws IOException {
        keys = KeyGeneratorUtil.generateMlDsa87KeyPair();
        try (InputStream input = MlDsa87Test.class.getResourceAsStream("/ml-dsa-87-vectors.properties")) {
            VECTORS.load(input);
        }
    }

    @Test
    void signsWithTheGeneralAndThePostQuantumMethods() throws Exception {
        for (byte[] signature : new byte[][] {
            CryptoUtil.sign(TEXT, keys.getPrivate()), SignatureUtil.signPostQuantum(TEXT, keys.getPrivate())
        }) {
            assertThat(signature).hasSize(SIGNATURE_BYTES);
            CryptoUtil.requireValidSignature(signature, TEXT, keys.getPublic());
            SignatureUtil.requireValidPostQuantum(signature, TEXT, keys.getPublic());
            assertThat(SignatureUtil.verifyPostQuantum(signature, "Other text", keys.getPublic()))
                    .isFalse();
            assertThat(CryptoUtil.verify(
                            signature,
                            TEXT,
                            KeyGeneratorUtil.generateMlDsa87KeyPair().getPublic()))
                    .isFalse();
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 64, 3373, SIGNATURE_BYTES - 1, SIGNATURE_BYTES + 1})
    void signatureOfWrongLengthIsNotValid(int length) throws Exception {
        byte[] signature = Arrays.copyOf(CryptoUtil.sign(TEXT, keys.getPrivate()), length);

        assertThat(CryptoUtil.verify(signature, TEXT, keys.getPublic())).isFalse();
    }

    /** The recommended type of key is still the combination with Ed25519. */
    @Test
    void isNotTheGeneralChoice() {
        PublicKey general = KeyGeneratorUtil.generatePostQuantumSigningKeyPair().getPublic();

        assertThat(KeyStorageUtil.getKeyMetadata(general).getAlgorithm()).isEqualTo(KeyAlgorithm.ML_DSA_65_ED25519);
    }

    @Test
    void certificateFromRfc9881() throws Exception {
        Certificate certificate = Certificate.getInstance(vector("certificate"));
        byte[] signed = certificate.getTBSCertificate().getEncoded(ASN1Encoding.DER);
        byte[] signature = certificate.getSignature().getOctets();
        PublicKey publicKey = KeyStorageUtil.publicKeyFromPem(PemBlock.format(vector("publicKey"), "PUBLIC KEY"));

        assertThat(CryptoUtil.verify(signature, signed, publicKey)).isTrue();
        signed[100] ^= 1;
        assertThat(CryptoUtil.verify(signature, signed, publicKey)).isFalse();
    }

    /** The key is saved in the form that it has, with and without a password. */
    @ParameterizedTest
    @ValueSource(strings = {"seed", "expanded", "both"})
    void allFormsOfThePrivateKeyInRfc9881(String form) throws Exception {
        PublicKey publicKey = KeyStorageUtil.publicKeyFromPem(PemBlock.format(vector("publicKey"), "PUBLIC KEY"));
        PrivateKey privateKey = KeyStorageUtil.privateKeyFromPem(PemBlock.format(vector(form), "PRIVATE KEY"));

        for (PrivateKey key : new PrivateKey[] {privateKey, saved(privateKey), savedEncrypted(privateKey)}) {
            assertThat(key.getEncoded()).isEqualTo(vector(form));
            assertThat(CryptoUtil.verify(CryptoUtil.sign(TEXT, key), TEXT, publicKey))
                    .isTrue();
        }
    }

    @Test
    void newKeysOnlyHaveTheSeed() throws Exception {
        assertThat(keys.getPrivate().getEncoded()).hasSize(SEED_KEY_BYTES);
        assertThat(saved(keys.getPrivate()).getEncoded()).hasSize(SEED_KEY_BYTES);
        assertThat(savedEncrypted(keys.getPrivate())).isEqualTo(keys.getPrivate());
    }

    /** The two parts of the key must belong together. */
    @Test
    void inconsistentPrivateKeyIsRejected() {
        byte[] encoded = vector("both");
        encoded[40] ^= 1; // in the seed

        assertThatThrownBy(() -> KeyStorageUtil.privateKeyFromPem(PemBlock.format(encoded, "PRIVATE KEY")))
                .isInstanceOf(GeneralSecurityException.class);
    }

    @Test
    void keysFromTheJdk() throws Exception {
        KeyPair jdkKeys = generate("ML-DSA-87", jdk());
        PublicKey loaded = KeyStorageUtil.publicKeyFromPem(KeyStorageUtil.publicKeyToPem(jdkKeys.getPublic()));

        assertThat(KeyStorageUtil.getKeyMetadata(jdkKeys.getPrivate()).getAlgorithm())
                .isEqualTo(KeyAlgorithm.ML_DSA_87);
        assertThat(KeyStorageUtil.getKeyMetadata(jdkKeys.getPublic()).getAlgorithm())
                .isEqualTo(KeyAlgorithm.ML_DSA_87);
        for (PrivateKey key : new PrivateKey[] {
            jdkKeys.getPrivate(), saved(jdkKeys.getPrivate()), savedEncrypted(jdkKeys.getPrivate())
        }) {
            byte[] signature = SignatureUtil.signPostQuantum(TEXT, key);

            assertThat(CryptoUtil.verify(signature, TEXT, jdkKeys.getPublic())).isTrue();
            assertThat(CryptoUtil.verify(signature, TEXT, loaded)).isTrue();
        }
    }

    @Test
    void signaturesBetweenBouncyCastleAndTheJdk() throws Exception {
        for (Provider provider : new Provider[] {BC, jdk()}) {
            Signature signer = Signature.getInstance("ML-DSA-87", provider);
            signer.initSign(keys.getPrivate());
            signer.update(DATA);
            assertThat(CryptoUtil.verify(signer.sign(), TEXT, keys.getPublic())).isTrue();

            Signature verifier = Signature.getInstance("ML-DSA-87", provider);
            verifier.initVerify(keys.getPublic());
            verifier.update(DATA);
            assertThat(verifier.verify(CryptoUtil.sign(TEXT, keys.getPrivate())))
                    .isTrue();
        }
    }

    /** The keys from the JDK are all named ML-DSA. The signatures are valid, but for another algorithm. */
    @ParameterizedTest
    @CsvSource({
        "ML-DSA-44, false",
        "ML-DSA-65, false",
        "ML-DSA-87-WITH-SHA512, false",
        "ML-DSA-44, true",
        "ML-DSA-65, true"
    })
    void otherParametersAreRejected(String algorithm, boolean fromJdk) throws Exception {
        Provider provider = fromJdk ? jdk() : BC;
        KeyPair other = generate(algorithm, provider);
        Signature signer = Signature.getInstance(algorithm, provider);
        signer.initSign(other.getPrivate());
        signer.update(DATA);
        byte[] signature = signer.sign();
        String privatePem = KeyStorageUtil.privateKeyToPem(other.getPrivate());
        String publicKey = KeyStorageUtil.publicKeyToBase64(other.getPublic());

        assertThatThrownBy(() -> CryptoUtil.sign(TEXT, other.getPrivate())).isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.signPostQuantum(TEXT, other.getPrivate()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> CryptoUtil.verify(signature, TEXT, other.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.verifyPostQuantum(signature, TEXT, other.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> KeyStorageUtil.getKeyMetadata(other.getPublic()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyStorageUtil.privateKeyFromPem(privatePem))
                .isInstanceOf(InvalidKeySpecException.class);
        assertThatThrownBy(() -> KeyStorageUtil.publicKeyFromBase64(publicKey))
                .isInstanceOf(InvalidKeySpecException.class);
        assertThatThrownBy(() -> KeyStorageUtil.publicKeyFromBase64(publicKey, KeyAlgorithm.ML_DSA_87))
                .isInstanceOf(InvalidKeySpecException.class);
    }

    /** Such as in hardware. The name does not say which parameters the key is for. */
    @ParameterizedTest
    @CsvSource(
            value = {"null", "AQID"},
            nullValues = "null")
    void keyWithUnknownParametersIsRejected(String encoded) {
        PrivateKey key = new NamedPrivateKey(encoded == null ? null : EncodingUtil.base64Decode(encoded));

        assertThatThrownBy(() -> CryptoUtil.sign(TEXT, key))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessage("The key cannot be used for signatures: ML-DSA");
    }

    @Test
    void otherSigningKeysAreNotPostQuantum() {
        KeyPair ed25519 = KeyGeneratorUtil.generateEd25519KeyPair();

        assertThatThrownBy(() -> SignatureUtil.signPostQuantum(TEXT, ed25519.getPrivate()))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessage("The key cannot be used for post-quantum signatures: Ed25519");
        assertThatThrownBy(() -> SignatureUtil.verifyPostQuantum(new byte[64], TEXT, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessage("publicKey cannot be null");
    }

    private PrivateKey saved(PrivateKey key) throws Exception {
        Path file = directory.resolve("key" + System.nanoTime() + ".pem");
        KeyStorageUtil.savePrivateKey(key, file);
        return KeyStorageUtil.loadPrivateKey(file, KeyAlgorithm.ML_DSA_87);
    }

    private PrivateKey savedEncrypted(PrivateKey key) throws Exception {
        Path file = directory.resolve("encrypted" + System.nanoTime() + ".pem");
        Password password = new Password("password");
        KeyStorageUtil.savePrivateKeyEncrypted(key, password, file);
        return KeyStorageUtil.loadPrivateKeyEncrypted(file, password, KeyAlgorithm.ML_DSA_87);
    }

    /** Older builds of JDK 17 do not have ML-DSA. */
    private static Provider jdk() {
        assumeTrue(JDK.getService("Signature", "ML-DSA") != null, "The JDK does not have its own ML-DSA");
        return JDK;
    }

    private static KeyPair generate(String algorithm, Provider provider) throws GeneralSecurityException {
        return KeyPairGenerator.getInstance(algorithm, provider).generateKeyPair();
    }

    private static byte[] vector(String name) {
        return EncodingUtil.base64Decode(VECTORS.getProperty(name));
    }

    private record NamedPrivateKey(byte[] encoded) implements PrivateKey {

        @Override
        public String getAlgorithm() {
            return "ML-DSA";
        }

        @Override
        public String getFormat() {
            return encoded == null ? null : "PKCS#8";
        }

        @Override
        public byte[] getEncoded() {
            return encoded;
        }
    }
}
