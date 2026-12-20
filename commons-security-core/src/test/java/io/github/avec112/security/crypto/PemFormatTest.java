package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.internal.PemBlock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.spec.InvalidKeySpecException;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The text must have exactly one PEM block, with the label for the type of key. */
class PemFormatTest {

    private static final Password PASSWORD = new Password("password");

    private static KeyPair keys;
    private static String privatePem;
    private static String encryptedPem;
    private static String publicPem;

    @TempDir
    private Path directory;

    @BeforeAll
    static void createKeys() throws Exception {
        keys = KeyGeneratorUtil.generateEcKeyPair();
        privatePem = KeyStorageUtil.privateKeyToPem(keys.getPrivate());
        encryptedPem = KeyStorageUtil.privateKeyToPem(keys.getPrivate(), PASSWORD);
        publicPem = KeyStorageUtil.publicKeyToPem(keys.getPublic());
    }

    @ParameterizedTest
    @ValueSource(strings = {"CERTIFICATE", "EC PRIVATE KEY", "private key", ""})
    void rejectsOtherLabels(String label) throws Exception {
        assertPrivateRejected(privatePem.replace("PRIVATE KEY", label));
        assertEncryptedRejected(encryptedPem.replace("ENCRYPTED PRIVATE KEY", label));
        assertPublicRejected(publicPem.replace("PUBLIC KEY", label));
    }

    @Test
    void rejectsTheLabelOfAnotherTypeOfKey() throws Exception {
        assertPrivateRejected(privatePem.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY"));
        assertEncryptedRejected(encryptedPem.replace("ENCRYPTED PRIVATE KEY", "PRIVATE KEY"));
        assertPublicRejected(publicPem.replace("PUBLIC KEY", "PRIVATE KEY"));
    }

    @Test
    void acceptsAnyLabelWhenOnlyTheBytesAreRead() {
        String certificate = publicPem.replace("PUBLIC KEY", "CERTIFICATE");

        assertThat(PemBlock.parse(certificate).content())
                .isEqualTo(keys.getPublic().getEncoded());
    }

    @Test
    void acceptsTextAroundTheBlock() throws Exception {
        String pem = "Bag Attributes\n    friendlyName: key\n" + publicPem + "Text after\n";

        assertThat(KeyStorageUtil.publicKeyFromPem(pem)).isEqualTo(keys.getPublic());
    }

    @Test
    void acceptsWindowsLineBreaksAndIndentation() throws Exception {
        assertThat(KeyStorageUtil.publicKeyFromPem(publicPem.replace("\n", "\r\n")))
                .isEqualTo(keys.getPublic());
        assertThat(KeyStorageUtil.publicKeyFromPem(publicPem.indent(4))).isEqualTo(keys.getPublic());
        assertThat(KeyStorageUtil.publicKeyFromPem(publicPem.strip())).isEqualTo(keys.getPublic());
    }

    @Test
    void rejectsMoreThanOneBlock() {
        String certificate = PemBlock.format(new byte[] {1, 2, 3}, "CERTIFICATE");

        assertMalformed(publicPem + publicPem);
        assertMalformed(publicPem + certificate);
        assertMalformed(certificate + publicPem);
    }

    @Test
    void rejectsIncompleteBlock() {
        assertMalformed(KeyStorageUtil.publicKeyToBase64(keys.getPublic()));
        assertMalformed(publicPem.replace("-----BEGIN PUBLIC KEY-----\n", ""));
        assertMalformed(publicPem.replace("-----END PUBLIC KEY-----\n", ""));
        assertMalformed(publicPem.replace("END PUBLIC KEY", "END CERTIFICATE"));
        assertMalformed("-----END PUBLIC KEY-----\n" + publicPem);
    }

    @Test
    void rejectsContentThatIsNotBase64() {
        assertMalformed(publicPem.replace("KEY-----\nM", "KEY-----\n!M"));
        assertMalformed(publicPem.replace("KEY-----\nM", "KEY-----\nProc-Type: 4,ENCRYPTED\n\nM"));
    }

    private void assertPrivateRejected(String pem) throws Exception {
        Path file = write(pem);
        assertThatThrownBy(() -> KeyStorageUtil.privateKeyFromPem(pem)).isInstanceOf(InvalidKeySpecException.class);
        assertThatThrownBy(() -> KeyStorageUtil.loadPrivateKey(file)).isInstanceOf(InvalidKeySpecException.class);
        assertThatThrownBy(() -> KeyStorageUtil.loadPrivateKey(file, KeyAlgorithm.EC))
                .isInstanceOf(InvalidKeySpecException.class);
    }

    private void assertEncryptedRejected(String pem) throws Exception {
        Path file = write(pem);
        assertThatThrownBy(() -> KeyStorageUtil.privateKeyFromPem(pem, PASSWORD))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD, KeyAlgorithm.EC))
                .isInstanceOf(BadCipherTextException.class);
    }

    private void assertPublicRejected(String pem) throws Exception {
        Path file = write(pem);
        assertThatThrownBy(() -> KeyStorageUtil.publicKeyFromPem(pem)).isInstanceOf(InvalidKeySpecException.class);
        assertThatThrownBy(() -> KeyStorageUtil.loadPublicKey(file)).isInstanceOf(InvalidKeySpecException.class);
        assertThatThrownBy(() -> KeyStorageUtil.loadPublicKey(file, KeyAlgorithm.EC))
                .isInstanceOf(InvalidKeySpecException.class);
    }

    private static void assertMalformed(String pem) {
        assertThatThrownBy(() -> KeyStorageUtil.publicKeyFromPem(pem)).isInstanceOf(InvalidKeySpecException.class);
        assertThatThrownBy(() -> PemBlock.parse(pem).content()).isInstanceOf(IllegalArgumentException.class);
    }

    private Path write(String pem) throws Exception {
        return Files.writeString(directory.resolve("key.pem"), pem);
    }
}
