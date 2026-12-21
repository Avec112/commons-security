package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.Password;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.spec.InvalidKeySpecException;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A valid key of another type than the one asked for must say which type it is, not only its object identifier. */
class KeyAlgorithmMismatchTest {

    private static final Password PASSWORD = new Password("password");

    private static KeyPair rsa;
    private static KeyPair xWing;

    @TempDir
    private Path directory;

    @BeforeAll
    static void createKeys() {
        rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        xWing = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
    }

    @Test
    void privateKeyOfAnotherType() throws Exception {
        Path file = directory.resolve("x-wing.pem");
        KeyStorageUtil.savePrivateKey(xWing.getPrivate(), file);

        assertMismatch(
                () -> KeyStorageUtil.loadPrivateKey(file, KeyAlgorithm.RSA), "The key is X_WING, but RSA was expected");
    }

    @Test
    void encryptedPrivateKeyOfAnotherType() throws Exception {
        Path file = directory.resolve("rsa.pem");
        KeyStorageUtil.savePrivateKeyEncrypted(rsa.getPrivate(), PASSWORD, file);

        assertMismatch(
                () -> KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD, KeyAlgorithm.X_WING),
                "The key is RSA, but X_WING was expected");
    }

    @Test
    void publicKeyOfAnotherType() throws Exception {
        Path file = directory.resolve("x-wing.pub");
        KeyStorageUtil.savePublicKey(xWing.getPublic(), file);

        assertMismatch(
                () -> KeyStorageUtil.loadPublicKey(file, KeyAlgorithm.EC), "The key is X_WING, but EC was expected");
    }

    @Test
    void publicKeyAsBase64OfAnotherType() {
        String base64 = KeyStorageUtil.publicKeyToBase64(rsa.getPublic());

        assertMismatch(
                () -> KeyStorageUtil.publicKeyFromBase64(base64, KeyAlgorithm.ED25519),
                "The key is RSA, but ED25519 was expected");
    }

    private static void assertMismatch(ThrowingCallable load, String message) {
        assertThatThrownBy(load)
                .isExactlyInstanceOf(InvalidKeySpecException.class)
                .hasMessage(message);
    }
}
