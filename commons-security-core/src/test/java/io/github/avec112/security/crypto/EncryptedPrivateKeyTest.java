package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.internal.PemBlock;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.Arrays;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.EncryptionScheme;
import org.bouncycastle.asn1.pkcs.KeyDerivationFunc;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EncryptedPrivateKeyTest {

    private static final Password PASSWORD = new Password("Passord123æøå");

    /** Created with "openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 10000". */
    private static final String CREATED_BY_OPENSSL = """
            -----BEGIN ENCRYPTED PRIVATE KEY-----
            MIGbMFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAj6bUy52Mn4HQICJxAw
            DAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEENcpOYUREQIK0hfM2laVDjAEQNcI
            Ep8qTdXaVak17KZW/uALKG8WS3wNP4H0gHh7WS3RIeJV8Ot0RYXns+UIDA2KCH3E
            3uIA8/Yn12Ffc/1s6Rc=
            -----END ENCRYPTED PRIVATE KEY-----
            """;

    /** The same key, unencrypted. */
    private static final String UNENCRYPTED = """
            -----BEGIN PRIVATE KEY-----
            MC4CAQAwBQYDK2VwBCIEIGQaxhjcGXwdkstljhEPM+h9gQuwHtEF0QsxNB4FsLK5
            -----END PRIVATE KEY-----
            """;

    @TempDir
    private Path directory;

    @ParameterizedTest
    @EnumSource(KeyAlgorithm.class)
    void saveAndLoad(KeyAlgorithm algorithm) throws Exception {
        PrivateKey privateKey = generate(algorithm).getPrivate();
        Path file = directory.resolve("private.pem");

        KeyStorageUtil.savePrivateKeyEncrypted(privateKey, PASSWORD, file);

        assertThat(Files.readString(file)).startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----");
        assertThat(KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD, algorithm))
                .isEqualTo(privateKey);
    }

    @Test
    void loadsKeyCreatedByOpenssl() throws Exception {
        PrivateKey expected = KeyStorageUtil.loadPrivateKey(write(UNENCRYPTED), KeyAlgorithm.ED25519);

        assertThat(KeyStorageUtil.loadPrivateKeyEncrypted(write(CREATED_BY_OPENSSL), PASSWORD, KeyAlgorithm.ED25519))
                .isEqualTo(expected);
    }

    @Test
    void wrongPasswordIsReportedAsBadCipherText() throws Exception {
        Path file = write(CREATED_BY_OPENSSL);

        // Some wrong passwords give valid padding, so one attempt is not enough
        for (int i = 0; i < 600; i++) {
            Password wrong = new Password("wrong" + i);
            assertThrows(
                    BadCipherTextException.class,
                    () -> KeyStorageUtil.loadPrivateKeyEncrypted(file, wrong, KeyAlgorithm.ED25519));
        }
    }

    @Test
    void unencryptedKeyIsRejected() throws Exception {
        Path file = write(UNENCRYPTED);

        assertThrows(
                BadCipherTextException.class,
                () -> KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD, KeyAlgorithm.ED25519));
    }

    /** The iteration count is read from the file, so a manipulated file could otherwise keep the CPU busy for hours. */
    @Test
    void extremeIterationCountIsRejected() throws Exception {
        PBKDF2Params kdf = new PBKDF2Params(
                new byte[16], Integer.MAX_VALUE, new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256));
        PBES2Parameters parameters = new PBES2Parameters(
                new KeyDerivationFunc(PKCSObjectIdentifiers.id_PBKDF2, kdf),
                new EncryptionScheme(NISTObjectIdentifiers.id_aes256_CBC, new DEROctetString(new byte[16])));
        byte[] encoded = new EncryptedPrivateKeyInfo(
                        new AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBES2, parameters), new byte[48])
                .getEncoded();
        Path file = write(PemBlock.format(encoded, "ENCRYPTED PRIVATE KEY"));

        assertThrows(
                BadCipherConfigurationException.class,
                () -> KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD, KeyAlgorithm.ED25519));
    }

    @Test
    void missingOrBlankPasswordIsRejected() throws Exception {
        PrivateKey privateKey = generate(KeyAlgorithm.ED25519).getPrivate();
        Path file = directory.resolve("private.pem");

        assertThrows(NullPointerException.class, () -> KeyStorageUtil.savePrivateKeyEncrypted(privateKey, null, file));
        assertThrows(
                IllegalArgumentException.class,
                () -> KeyStorageUtil.savePrivateKeyEncrypted(privateKey, new Password(" "), file));
        assertThat(file).doesNotExist();
    }

    /** Callers should not have to catch Exception. */
    @Test
    void keyStorageDeclaresSpecificExceptions() {
        assertThat(KeyStorageUtil.class.getDeclaredMethods())
                .filteredOn(method -> Arrays.asList(method.getExceptionTypes()).contains(Exception.class))
                .isEmpty();
    }

    private static KeyPair generate(KeyAlgorithm algorithm) throws Exception {
        return switch (algorithm) {
            case RSA -> KeyGeneratorUtil.generateRsaKeyPair2048();
            case EC -> KeyGeneratorUtil.generateSecp256r1KeyPair();
            case ED25519 -> KeyGeneratorUtil.generateEd25519KeyPair();
            case X_WING -> KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
            case ML_DSA_65_ED25519 -> KeyGeneratorUtil.generatePostQuantumSigningKeyPair();
        };
    }

    private Path write(String pem) throws IOException {
        return Files.writeString(Files.createTempFile(directory, "key", ".pem"), pem);
    }
}
