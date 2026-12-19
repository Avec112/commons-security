package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.spec.InvalidKeySpecException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The encoded keys say which algorithm they are for, so it does not have to be given. */
class KeyFromPemTest {

    private static final Password PASSWORD = new Password("Password123!");

    @TempDir
    private Path directory;

    @ParameterizedTest
    @EnumSource(KeyAlgorithm.class)
    void loadsFilesWithoutTheAlgorithm(KeyAlgorithm algorithm) throws Exception {
        KeyPair keys = generate(algorithm);
        Path plain = directory.resolve("private.pem");
        Path encrypted = directory.resolve("encrypted.pem");
        Path publicKey = directory.resolve("public.pem");
        KeyStorageUtil.savePrivateKey(keys.getPrivate(), plain);
        KeyStorageUtil.savePrivateKeyEncrypted(keys.getPrivate(), PASSWORD, encrypted);
        KeyStorageUtil.savePublicKey(keys.getPublic(), publicKey);

        assertThat(KeyStorageUtil.loadPrivateKey(plain)).isEqualTo(keys.getPrivate());
        assertThat(KeyStorageUtil.loadPrivateKeyEncrypted(encrypted, PASSWORD)).isEqualTo(keys.getPrivate());
        assertThat(KeyStorageUtil.loadPublicKey(publicKey)).isEqualTo(keys.getPublic());
    }

    /** For keys that are not in files, for example from a secret manager. */
    @ParameterizedTest
    @EnumSource(KeyAlgorithm.class)
    void convertsToAndFromText(KeyAlgorithm algorithm) throws Exception {
        KeyPair keys = generate(algorithm);

        String plain = KeyStorageUtil.privateKeyToPem(keys.getPrivate());
        String encrypted = KeyStorageUtil.privateKeyToPem(keys.getPrivate(), PASSWORD);
        String publicKey = KeyStorageUtil.publicKeyToPem(keys.getPublic());

        assertThat(encrypted).startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----");
        assertThat(KeyStorageUtil.privateKeyFromPem(plain)).isEqualTo(keys.getPrivate());
        assertThat(KeyStorageUtil.privateKeyFromPem(encrypted, PASSWORD)).isEqualTo(keys.getPrivate());
        assertThat(KeyStorageUtil.publicKeyFromPem(publicKey)).isEqualTo(keys.getPublic());
    }

    @Test
    void importsPublicKeyFromBase64WithoutTheAlgorithm() throws Exception {
        KeyPair keys = generate(KeyAlgorithm.ED25519);

        String base64 = KeyStorageUtil.exportPublicKeyAsBase64(keys.getPublic());

        assertThat(KeyStorageUtil.importPublicKeyFromBase64(base64)).isEqualTo(keys.getPublic());
    }

    @Test
    void wrongPasswordIsBadCipherText() throws Exception {
        String pem = KeyStorageUtil.privateKeyToPem(generate(KeyAlgorithm.EC).getPrivate(), PASSWORD);

        assertThatThrownBy(() -> KeyStorageUtil.privateKeyFromPem(pem, new Password("wrong")))
                .isInstanceOf(BadCipherTextException.class);
    }

    @Test
    void encryptedKeyWithoutPasswordIsRejected() throws Exception {
        String pem = KeyStorageUtil.privateKeyToPem(generate(KeyAlgorithm.EC).getPrivate(), PASSWORD);

        assertThatThrownBy(() -> KeyStorageUtil.privateKeyFromPem(pem)).isInstanceOf(InvalidKeySpecException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"AAAA", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"})
    void textThatIsNotAKeyIsRejected(String pem) {
        assertThatThrownBy(() -> KeyStorageUtil.privateKeyFromPem(pem)).isInstanceOf(InvalidKeySpecException.class);
        assertThatThrownBy(() -> KeyStorageUtil.publicKeyFromPem(pem)).isInstanceOf(InvalidKeySpecException.class);
    }

    @Test
    void unsupportedAlgorithmIsRejected() throws Exception {
        KeyPair keys = java.security.KeyPairGenerator.getInstance("X25519").generateKeyPair();
        String pem = KeyStorageUtil.privateKeyToPem(keys.getPrivate());

        assertThatThrownBy(() -> KeyStorageUtil.privateKeyFromPem(pem)).isInstanceOf(InvalidKeySpecException.class);
    }

    private static KeyPair generate(KeyAlgorithm algorithm) throws Exception {
        return switch (algorithm) {
            case RSA -> KeyGeneratorUtil.generateRsaKeyPair2048();
            case EC -> KeyGeneratorUtil.generateEcKeyPair();
            case ED25519 -> KeyGeneratorUtil.generateEd25519KeyPair();
            case X_WING -> KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
            case ML_DSA_65_ED25519 -> KeyGeneratorUtil.generatePostQuantumSigningKeyPair();
        };
    }
}
