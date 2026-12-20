package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.PublicKey;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

/** Replacing key files on all systems. {@link KeyFilePermissionsTest} is skipped without POSIX permissions. */
class KeyFileReplacementTest {

    @TempDir
    private Path directory;

    @Test
    void replacesExistingFiles() throws Exception {
        Path secretFile = directory.resolve("aes.key");
        Path publicFile = directory.resolve("public.pem");
        KeyStorageUtil.saveAesKey(KeyGeneratorUtil.generateAesKey(), secretFile, StandardCopyOption.REPLACE_EXISTING);
        KeyStorageUtil.savePublicKey(publicKey(), publicFile, StandardCopyOption.REPLACE_EXISTING);
        SecretKey secretKey = KeyGeneratorUtil.generateAesKey();
        PublicKey publicKey = publicKey();

        KeyStorageUtil.saveAesKey(secretKey, secretFile, StandardCopyOption.REPLACE_EXISTING);
        KeyStorageUtil.savePublicKey(publicKey, publicFile, StandardCopyOption.REPLACE_EXISTING);

        assertThat(KeyStorageUtil.loadAesKey(secretFile)).isEqualTo(secretKey);
        assertThat(KeyStorageUtil.loadPublicKey(publicFile)).isEqualTo(publicKey);
        assertOnlyFiles(secretFile, publicFile);
    }

    /** Windows refuses to replace a file that is open, so a key could not be replaced while another program read it. */
    @Test
    void replacesAFileThatIsOpenForAShortTime() throws Exception {
        Path file = directory.resolve("public.pem");
        KeyStorageUtil.savePublicKey(publicKey(), file, StandardCopyOption.REPLACE_EXISTING);
        PublicKey key = publicKey();

        CompletableFuture<Void> saving;
        try (InputStream open = new FileInputStream(file.toFile())) {
            assertThat(open.read()).isPositive();
            saving = CompletableFuture.runAsync(() -> {
                try {
                    KeyStorageUtil.savePublicKey(key, file, StandardCopyOption.REPLACE_EXISTING);
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
            Thread.sleep(100);
        }

        saving.get(30, TimeUnit.SECONDS);
        assertThat(KeyStorageUtil.loadPublicKey(file)).isEqualTo(key);
        assertOnlyFiles(file);
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void keepsTheOldKeyIfTheFileIsStillOpen() throws Exception {
        Path file = directory.resolve("aes.key");
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        KeyStorageUtil.saveAesKey(key, file, StandardCopyOption.REPLACE_EXISTING);
        SecretKey other = KeyGeneratorUtil.generateAesKey();

        try (InputStream open = new FileInputStream(file.toFile())) {
            assertThat(open.read()).isPositive();
            assertThatThrownBy(() -> KeyStorageUtil.saveAesKey(other, file, StandardCopyOption.REPLACE_EXISTING))
                    .isInstanceOf(IOException.class);
        }

        assertThat(KeyStorageUtil.loadAesKey(file)).isEqualTo(key);
        assertOnlyFiles(file);
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void keepsAReadOnlyFileOnWindows() throws Exception {
        Path file = directory.resolve("public.pem");
        PublicKey key = publicKey();
        KeyStorageUtil.savePublicKey(key, file, StandardCopyOption.REPLACE_EXISTING);
        assertThat(file.toFile().setReadOnly()).isTrue();
        PublicKey other = publicKey();

        try {
            assertThatThrownBy(() -> KeyStorageUtil.savePublicKey(other, file, StandardCopyOption.REPLACE_EXISTING))
                    .isInstanceOf(IOException.class);
            assertThat(KeyStorageUtil.loadPublicKey(file)).isEqualTo(key);
            assertOnlyFiles(file);
        } finally {
            file.toFile().setWritable(true); // so that the directory can be deleted
        }
    }

    private void assertOnlyFiles(Path... expected) throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files).containsExactlyInAnyOrder(expected);
        }
    }

    private static PublicKey publicKey() throws Exception {
        return KeyGeneratorUtil.generateEd25519KeyPair().getPublic();
    }
}
