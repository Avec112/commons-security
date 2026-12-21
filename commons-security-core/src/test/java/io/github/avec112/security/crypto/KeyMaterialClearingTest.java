package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.domain.Password;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/** The copies that a key gives of its value are cleared, but never the key itself. */
class KeyMaterialClearingTest {

    private static final Password PASSWORD = new Password("Password123!");

    @TempDir
    private Path directory;

    @Test
    void copiesOfSecretKeysAreCleared() throws Exception {
        TrackedSecretKey aes = new TrackedSecretKey(KeyGeneratorUtil.generateAesKey(), true);
        TrackedSecretKey hmac = new TrackedSecretKey(KeyGeneratorUtil.generateHmacKey(), true);

        KeyStorageUtil.saveAesKey(aes, directory.resolve("aes"));
        KeyStorageUtil.saveAesKeyEncrypted(aes, PASSWORD, directory.resolve("aes-encrypted"));
        KeyStorageUtil.saveHmacKey(hmac, directory.resolve("hmac"));
        KeyStorageUtil.saveHmacKeyEncrypted(hmac, PASSWORD, directory.resolve("hmac-encrypted"));

        assertCleared(aes.returned);
        assertCleared(hmac.returned);
    }

    /** {@code getEncoded()} is not required to return a copy, and a key of zeros would then be used without an error. */
    @Test
    void secretKeyThatReturnsItsOwnArrayIsNotChanged() throws Exception {
        SecretKey original = KeyGeneratorUtil.generateAesKey();
        TrackedSecretKey key = new TrackedSecretKey(original, false);

        KeyStorageUtil.saveAesKey(key, directory.resolve("aes"));
        KeyStorageUtil.saveAesKeyEncrypted(key, PASSWORD, directory.resolve("aes-encrypted"));

        assertThat(key.getEncoded()).isEqualTo(original.getEncoded());
        assertThat(KeyStorageUtil.loadAesKey(directory.resolve("aes"))).isEqualTo(original);
        assertThat(KeyStorageUtil.loadAesKeyEncrypted(directory.resolve("aes-encrypted"), PASSWORD))
                .isEqualTo(original);
    }

    static Stream<PrivateKey> privateKeys() {
        return Stream.of(
                KeyGeneratorUtil.generateSecp256r1KeyPair().getPrivate(),
                // The encoding includes the public key, so a second copy without it is made
                KeyGeneratorUtil.generateEd25519KeyPair().getPrivate());
    }

    @ParameterizedTest
    @MethodSource("privateKeys")
    void copiesOfPrivateKeysAreCleared(PrivateKey original) throws Exception {
        TrackedPrivateKey key = new TrackedPrivateKey(original, true);

        String pem = KeyStorageUtil.privateKeyToPem(key);
        String encrypted = KeyStorageUtil.privateKeyToPem(key, PASSWORD);

        assertCleared(key.returned);
        assertThat(KeyStorageUtil.privateKeyFromPem(pem)).isEqualTo(original);
        assertThat(KeyStorageUtil.privateKeyFromPem(encrypted, PASSWORD)).isEqualTo(original);
    }

    @ParameterizedTest
    @MethodSource("privateKeys")
    void privateKeyThatReturnsItsOwnArrayIsNotChanged(PrivateKey original) throws Exception {
        TrackedPrivateKey key = new TrackedPrivateKey(original, false);

        KeyStorageUtil.privateKeyToPem(key);
        KeyStorageUtil.privateKeyToPem(key, PASSWORD);

        assertThat(key.getEncoded()).isEqualTo(original.getEncoded());
    }

    private static void assertCleared(List<byte[]> copies) {
        assertThat(copies).isNotEmpty().allSatisfy(copy -> assertThat(copy).containsOnly(0));
    }

    /** Remembers the arrays it has returned, which are copies or always the same array. */
    private static final class TrackedSecretKey implements SecretKey {

        private final transient List<byte[]> returned = new ArrayList<>();
        private final String algorithm;
        private final byte[] value;
        private final boolean copies;

        TrackedSecretKey(SecretKey key, boolean copies) {
            this.algorithm = key.getAlgorithm();
            this.value = key.getEncoded();
            this.copies = copies;
        }

        @Override
        public String getAlgorithm() {
            return algorithm;
        }

        @Override
        public String getFormat() {
            return "RAW";
        }

        @Override
        public byte[] getEncoded() {
            byte[] result = copies ? value.clone() : value;
            returned.add(result);
            return result;
        }
    }

    /** Like {@link TrackedSecretKey}, for private keys. */
    private static final class TrackedPrivateKey implements PrivateKey {

        private final transient List<byte[]> returned = new ArrayList<>();
        private final String algorithm;
        private final byte[] value;
        private final boolean copies;

        TrackedPrivateKey(PrivateKey key, boolean copies) {
            this.algorithm = key.getAlgorithm();
            this.value = key.getEncoded();
            this.copies = copies;
        }

        @Override
        public String getAlgorithm() {
            return algorithm;
        }

        @Override
        public String getFormat() {
            return "PKCS#8";
        }

        @Override
        public byte[] getEncoded() {
            byte[] result = copies ? value.clone() : value;
            returned.add(result);
            return result;
        }
    }
}
