package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.internal.Concurrently;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.KeyPair;
import java.security.spec.InvalidKeySpecException;
import java.util.List;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A lost key cannot be recreated, so mistakes must give an exception before anything is written. */
class KeyFileSafetyTest {

    private static final Password PASSWORD = new Password("StrongPassword123!");

    @TempDir
    Path dir;

    interface Save {
        void to(Path file, java.nio.file.CopyOption... options) throws Exception;
    }

    private static List<Save> allSaveMethods() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateEd25519KeyPair();
        SecretKey aes = KeyGeneratorUtil.generateAesKey();
        SecretKey hmac = KeyGeneratorUtil.generateHmacKey();
        return List.of(
                (file, options) -> KeyStorageUtil.savePrivateKey(keyPair.getPrivate(), file, options),
                (file, options) ->
                        KeyStorageUtil.savePrivateKeyEncrypted(keyPair.getPrivate(), PASSWORD, file, options),
                (file, options) -> KeyStorageUtil.savePublicKey(keyPair.getPublic(), file, options),
                (file, options) -> KeyStorageUtil.saveAesKey(aes, file, options),
                (file, options) -> KeyStorageUtil.saveAesKeyEncrypted(aes, PASSWORD, file, options),
                (file, options) -> KeyStorageUtil.saveHmacKey(hmac, file, options),
                (file, options) -> KeyStorageUtil.saveHmacKeyEncrypted(hmac, PASSWORD, file, options));
    }

    @Test
    void anExistingFileIsNotReplaced() throws Exception {
        int i = 0;
        for (Save save : allSaveMethods()) {
            Path file = dir.resolve("key" + i++);
            Files.writeString(file, "old key");

            assertThatThrownBy(() -> save.to(file)).isInstanceOf(FileAlreadyExistsException.class);
            assertThat(file).hasContent("old key");
            try (var files = Files.list(dir)) {
                assertThat(files).as("no temporary file is left").hasSize(i);
            }
        }
    }

    /** Such as several instances of an application that create the key if it is missing. */
    @Test
    void onlyOneOfSeveralSavesToANewFileSucceeds() throws Exception {
        int i = 0;
        for (Save save : allSaveMethods()) {
            Path file = dir.resolve("key" + i++);

            assertThat(Concurrently.successes(() -> save.to(file))).isEqualTo(1);
        }
        try (var files = Files.list(dir)) {
            assertThat(files).as("no temporary file is left").hasSize(i);
        }
    }

    @Test
    void anExistingFileIsReplacedWhenAskedFor() throws Exception {
        int i = 0;
        for (Save save : allSaveMethods()) {
            Path file = dir.resolve("key" + i++);
            Files.writeString(file, "old key");

            save.to(file, StandardCopyOption.REPLACE_EXISTING);

            assertThat(Files.readString(file)).isNotEqualTo("old key");
        }
    }

    @Test
    void aNewFileIsCreatedWithoutOptions() throws Exception {
        int i = 0;
        for (Save save : allSaveMethods()) {
            Path file = dir.resolve("key" + i++);
            save.to(file);
            assertThat(file).exists();
        }
    }

    @Test
    void otherOptionsAreRejected() throws Exception {
        for (Save save : allSaveMethods()) {
            Path file = dir.resolve("key");
            assertThatThrownBy(() -> save.to(file, StandardCopyOption.ATOMIC_MOVE))
                    .isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> save.to(file, LinkOption.NOFOLLOW_LINKS))
                    .isInstanceOf(IllegalArgumentException.class);
            assertThat(file).doesNotExist();
        }
    }

    /** Catching IOException to mean "no key yet" must not also catch "this is another kind of key file". */
    @Test
    void wrongContentIsNotAnIoException() throws Exception {
        Path encrypted = dir.resolve("encrypted");
        KeyStorageUtil.saveAesKeyEncrypted(KeyGeneratorUtil.generateAesKey(), PASSWORD, encrypted);
        Path pem = dir.resolve("pem");
        KeyStorageUtil.savePublicKey(KeyGeneratorUtil.generateEd25519KeyPair().getPublic(), pem);
        Path damaged = dir.resolve("damaged");
        Files.writeString(damaged, "not Base64!");
        Path empty = dir.resolve("empty");
        Files.writeString(empty, "");
        Path notText = dir.resolve("not-text");
        Files.write(notText, new byte[] {(byte) 0xff, 'A', 'A', '='});

        for (Path file : List.of(encrypted, pem, damaged, empty, notText)) {
            assertThatThrownBy(() -> KeyStorageUtil.loadAesKey(file)).isInstanceOf(InvalidKeySpecException.class);
            assertThatThrownBy(() -> KeyStorageUtil.loadHmacKey(file)).isInstanceOf(InvalidKeySpecException.class);
        }
    }

    interface Load {
        void from(Path file) throws Exception;
    }

    /** All load methods tell a missing file from wrong content, also when the file is not text. */
    @Test
    void everyLoadMethodReportsWrongContentAsWrongContent() throws Exception {
        List<Load> unencrypted = List.of(
                KeyStorageUtil::loadAesKey,
                KeyStorageUtil::loadHmacKey,
                KeyStorageUtil::loadPrivateKey,
                file -> KeyStorageUtil.loadPrivateKey(file, KeyAlgorithm.ED25519),
                KeyStorageUtil::loadPublicKey,
                file -> KeyStorageUtil.loadPublicKey(file, KeyAlgorithm.ED25519));
        List<Load> encrypted = List.of(
                file -> KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD),
                file -> KeyStorageUtil.loadPrivateKeyEncrypted(file, PASSWORD, KeyAlgorithm.ED25519),
                file -> KeyStorageUtil.loadAesKeyEncrypted(file, PASSWORD),
                file -> KeyStorageUtil.loadHmacKeyEncrypted(file, PASSWORD));
        Path missing = dir.resolve("missing");
        Path notText = Files.write(dir.resolve("not-text"), new byte[] {(byte) 0xff, (byte) 0xfe, 'A', '='});
        Path empty = Files.writeString(dir.resolve("empty"), "");
        Path wrongText = Files.writeString(dir.resolve("wrong-text"), "not a key");

        for (Load load : unencrypted) {
            assertThatThrownBy(() -> load.from(missing)).isInstanceOf(java.nio.file.NoSuchFileException.class);
            for (Path file : List.of(notText, empty, wrongText)) {
                assertThatThrownBy(() -> load.from(file)).isInstanceOf(InvalidKeySpecException.class);
            }
        }
        for (Load load : encrypted) {
            assertThatThrownBy(() -> load.from(missing)).isInstanceOf(java.nio.file.NoSuchFileException.class);
            for (Path file : List.of(notText, empty, wrongText)) {
                assertThatThrownBy(() -> load.from(file)).isInstanceOf(BadCipherTextException.class);
            }
        }
    }

    @Test
    void aMissingFileIsAnIoException() {
        Path missing = dir.resolve("missing");

        assertThatThrownBy(() -> KeyStorageUtil.loadAesKey(missing))
                .isInstanceOf(java.nio.file.NoSuchFileException.class);
    }

    @Test
    void secretKeysMustHaveTheRightType() throws Exception {
        SecretKey aes = KeyGeneratorUtil.generateAesKey();
        SecretKey hmac = KeyGeneratorUtil.generateHmacKey();
        Path file = dir.resolve("key");

        assertThatThrownBy(() -> KeyStorageUtil.saveAesKey(hmac, file)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyStorageUtil.saveAesKeyEncrypted(hmac, PASSWORD, file))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyStorageUtil.saveHmacKey(aes, file)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyStorageUtil.saveHmacKeyEncrypted(aes, PASSWORD, file))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(file).doesNotExist();
    }

    @Test
    void hmacKeysMustHaveAtLeast128Bits() throws Exception {
        Path file = dir.resolve("key");

        assertThatThrownBy(() -> KeyStorageUtil.saveHmacKey(new SecretKeySpec(new byte[15], "HmacSHA256"), file))
                .isInstanceOf(IllegalArgumentException.class);
        KeyStorageUtil.saveHmacKey(new SecretKeySpec(new byte[16], "HmacSHA512"), file);
        assertThat(KeyStorageUtil.loadHmacKey(file).getEncoded()).hasSize(16);
    }

    /** Such as a key in an HSM. */
    @Test
    void keysWithoutAValueAreRejected() throws Exception {
        Path file = dir.resolve("key");
        SecretKey hidden = new SecretKeySpec(new byte[32], "AES") {
            @Override
            public byte[] getEncoded() {
                return null;
            }
        };

        assertThatThrownBy(() -> KeyStorageUtil.saveAesKey(hidden, file))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("exported");
        assertThat(file).doesNotExist();
    }
}
