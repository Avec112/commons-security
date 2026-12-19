package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.avec112.security.crypto.domain.Password;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Files with secret keys must only be readable by the owner. */
class KeyFilePermissionsTest {

    private static final Password PASSWORD = new Password("password");

    @TempDir
    private Path directory;

    private Path file;

    @BeforeEach
    void setUp() {
        assumeTrue(directory.getFileSystem().supportedFileAttributeViews().contains("posix"));
        file = directory.resolve("key");
    }

    @Test
    void privateKey() throws Exception {
        KeyStorageUtil.savePrivateKey(keyPair().getPrivate(), file);

        assertOnlyOwnerHasAccess();
    }

    @Test
    void encryptedPrivateKey() throws Exception {
        KeyStorageUtil.savePrivateKeyEncrypted(keyPair().getPrivate(), PASSWORD, file);

        assertOnlyOwnerHasAccess();
    }

    @Test
    void aesKey() throws Exception {
        KeyStorageUtil.saveAesKey(KeyGeneratorUtil.generateAesKey(), file);

        assertOnlyOwnerHasAccess();
    }

    @Test
    void encryptedAesKey() throws Exception {
        KeyStorageUtil.saveAesKeyEncrypted(KeyGeneratorUtil.generateAesKey(), PASSWORD, file);

        assertOnlyOwnerHasAccess();
    }

    @Test
    void replacesAnExistingFileThatOthersCanRead() throws Exception {
        Files.writeString(file, "a longer text than the key, which must be gone afterwards");
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        KeyStorageUtil.saveAesKey(key, file);

        assertOnlyOwnerHasAccess();
        assertThat(KeyStorageUtil.loadAesKey(file)).isEqualTo(key);
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files).containsExactly(file);
        }
    }

    /** If the old file was deleted first, the key would be lost if the process stopped before the new one was in place. */
    @Test
    void theFileAlwaysExistsWhileItIsReplaced() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        KeyStorageUtil.saveAesKey(key, file);

        CompletableFuture<Void> replacements = CompletableFuture.runAsync(() -> {
            try {
                for (int i = 0; i < 2000; i++) {
                    KeyStorageUtil.saveAesKey(key, file);
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        boolean alwaysExists = true;
        while (!replacements.isDone()) {
            alwaysExists &= Files.exists(file);
        }

        replacements.join();
        assertThat(alwaysExists).isTrue();
    }

    @Test
    void keepsASymbolicLink() throws Exception {
        Files.writeString(file, "old");
        Path link = Files.createSymbolicLink(directory.resolve("link"), file);
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        KeyStorageUtil.saveAesKey(key, link);

        assertThat(link).isSymbolicLink();
        assertThat(KeyStorageUtil.loadAesKey(file)).isEqualTo(key);
        assertOnlyOwnerHasAccess();
    }

    private void assertOnlyOwnerHasAccess() throws IOException {
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(file)))
                .isEqualTo("rw-------");
    }

    private static KeyPair keyPair() throws Exception {
        return KeyGeneratorUtil.generateEd25519KeyPair();
    }
}
