package io.github.avec112.security.crypto.aes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.internal.Concurrently;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.stream.Stream;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The target is either the whole file or nothing. */
class AesCipherFileTest {

    private static final AesCipher CIPHER = AesCipher.withDefaults();
    private static final int CHUNK = 64 * 1024 + 16; // encrypted
    private static final int HEADER = 18;

    @TempDir
    private Path directory;

    private SecretKey key;
    private Path original;
    private Path encrypted;
    private Path decrypted;

    @BeforeEach
    void setUp() throws Exception {
        key = KeyGeneratorUtil.generateAesKey();
        original = Files.write(directory.resolve("original"), RandomUtil.randomBytes(200_000)); // several chunks
        encrypted = directory.resolve("encrypted");
        decrypted = directory.resolve("decrypted");
    }

    @Test
    void onlyOneOfSeveralFilesWithTheSameTargetIsCreated() throws Exception {
        assertThat(Concurrently.successes(() -> CIPHER.encryptFile(original, encrypted, key)))
                .isEqualTo(1);
        assertThat(Concurrently.successes(() -> CIPHER.decryptFile(encrypted, decrypted, key)))
                .isEqualTo(1);

        assertThat(decrypted).hasSameBinaryContentAs(original);
        assertFiles(original, encrypted, decrypted);
    }

    @Test
    void withKey() throws Exception {
        CIPHER.encryptFile(original, encrypted, key);
        CIPHER.decryptFile(encrypted, decrypted, key);

        assertThat(decrypted).hasSameBinaryContentAs(original);
        assertFiles(original, encrypted, decrypted);
    }

    @Test
    void withPassword() throws Exception {
        Password password = new Password("password");

        CIPHER.encryptFile(original, encrypted, password);
        CIPHER.decryptFile(encrypted, decrypted, password);

        assertThat(decrypted).hasSameBinaryContentAs(original);
    }

    @Test
    void withKeyRing() throws Exception {
        KeyRing keys = KeyRing.of("2026", key);

        CIPHER.encryptFile(original, encrypted, keys);
        CIPHER.decryptFile(
                encrypted,
                decrypted,
                KeyRing.of("2027", KeyGeneratorUtil.generateAesKey()).withOldKey("2026", key));

        assertThat(decrypted).hasSameBinaryContentAs(original);
    }

    @Test
    void emptyFile() throws Exception {
        Path empty = Files.createFile(directory.resolve("empty"));

        CIPHER.encryptFile(empty, encrypted, key);
        CIPHER.decryptFile(encrypted, decrypted, key);

        assertThat(decrypted).isEmptyFile();
    }

    @Test
    void hasTheSameFormatAsStreams() throws Exception {
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        CIPHER.encrypt(new ByteArrayInputStream(Files.readAllBytes(original)), stream, key);
        Files.write(encrypted, stream.toByteArray());
        Path encryptedAsFile = directory.resolve("encryptedAsFile");
        ByteArrayOutputStream decryptedAsStream = new ByteArrayOutputStream();

        CIPHER.decryptFile(encrypted, decrypted, key);
        CIPHER.encryptFile(original, encryptedAsFile, key);
        CIPHER.decrypt(new ByteArrayInputStream(Files.readAllBytes(encryptedAsFile)), decryptedAsStream, key);

        assertThat(decrypted).hasSameBinaryContentAs(original);
        assertThat(original).hasBinaryContent(decryptedAsStream.toByteArray());
    }

    @Test
    void usesTheAssociatedData() throws Exception {
        AesCipher withContext = CIPHER.withAssociatedData(new byte[] {1});
        withContext.encryptFile(original, encrypted, key);

        assertRejected(key);
        withContext.decryptFile(encrypted, decrypted, key);

        assertThat(decrypted).hasSameBinaryContentAs(original);
    }

    @Test
    void wrongKey() throws Exception {
        CIPHER.encryptFile(original, encrypted, key);

        assertRejected(KeyGeneratorUtil.generateAesKey());
    }

    /** The first chunks are then decrypted before the error is found. */
    @Test
    void changeInTheLastChunk() throws Exception {
        CIPHER.encryptFile(original, encrypted, key);
        byte[] data = Files.readAllBytes(encrypted);
        data[data.length - 1] ^= 1;
        Files.write(encrypted, data);

        assertRejected(key);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, HEADER, HEADER + CHUNK, HEADER + 2 * CHUNK, HEADER + 2 * CHUNK + 100})
    void truncatedFile(int length) throws Exception {
        CIPHER.encryptFile(original, encrypted, key);
        Files.write(encrypted, Arrays.copyOf(Files.readAllBytes(encrypted), length));

        assertRejected(key);
    }

    @Test
    void existingTargetIsKept() throws Exception {
        CIPHER.encryptFile(original, encrypted, key);
        Files.writeString(decrypted, "existing");
        byte[] encryptedContent = Files.readAllBytes(encrypted);

        assertThatThrownBy(() -> CIPHER.decryptFile(encrypted, decrypted, key))
                .isInstanceOf(FileAlreadyExistsException.class)
                .hasMessageContaining(decrypted.toString());
        assertThatThrownBy(() -> CIPHER.encryptFile(original, encrypted, key))
                .isInstanceOf(FileAlreadyExistsException.class);

        assertThat(decrypted).hasContent("existing");
        assertThat(encrypted).hasBinaryContent(encryptedContent);
        assertFiles(original, encrypted, decrypted);
    }

    @Test
    void sourceCannotBeTheTarget() throws Exception {
        byte[] content = Files.readAllBytes(original);

        assertThatThrownBy(() -> CIPHER.encryptFile(original, original, key))
                .isInstanceOf(FileAlreadyExistsException.class);

        assertThat(original).hasBinaryContent(content);
    }

    /** Someone else could otherwise decide where the file is written. */
    @Test
    void symbolicLinkToAMissingFileIsAnExistingTarget() throws Exception {
        assumePosix();
        Path missing = directory.resolve("missing");
        Files.createSymbolicLink(encrypted, missing);

        assertThatThrownBy(() -> CIPHER.encryptFile(original, encrypted, key))
                .isInstanceOf(FileAlreadyExistsException.class);

        assertThat(missing).doesNotExist();
    }

    @Test
    void missingSourceOrDirectory() throws Exception {
        Path missing = directory.resolve("missing");

        assertThatThrownBy(() -> CIPHER.encryptFile(missing, encrypted, key)).isInstanceOf(NoSuchFileException.class);
        assertThatThrownBy(() -> CIPHER.encryptFile(original, missing.resolve("file"), key))
                .isInstanceOf(NoSuchFileException.class);

        assertFiles(original);
    }

    @Test
    void invalidKeyLeavesNoFile() throws Exception {
        SecretKey invalid = new javax.crypto.spec.SecretKeySpec(new byte[5], "AES");

        assertThatThrownBy(() -> CIPHER.encryptFile(original, encrypted, invalid))
                .isInstanceOf(BadCipherConfigurationException.class);

        assertFiles(original);
    }

    @Test
    void onlyTheOwnerHasAccessToTheDecryptedFile() throws Exception {
        assumePosix();
        Path ordinary = Files.createFile(directory.resolve("ordinary"));

        CIPHER.encryptFile(original, encrypted, key);
        CIPHER.decryptFile(encrypted, decrypted, key);

        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(decrypted)))
                .isEqualTo("rw-------");
        assertThat(Files.getPosixFilePermissions(encrypted)).isEqualTo(Files.getPosixFilePermissions(ordinary));
    }

    private void assertRejected(SecretKey usedKey) throws IOException {
        assertThatThrownBy(() -> CIPHER.decryptFile(encrypted, decrypted, usedKey))
                .isInstanceOf(BadCipherTextException.class);
        assertFiles(original, encrypted);
    }

    /** Also shows that there are no temporary files left. */
    private void assertFiles(Path... expected) throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files).containsExactlyInAnyOrder(expected);
        }
    }

    private void assumePosix() {
        assumeTrue(directory.getFileSystem().supportedFileAttributeViews().contains("posix"));
    }
}
