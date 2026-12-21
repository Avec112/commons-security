package io.github.avec112.security.internal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystem;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class TemporaryFileTest {

    private static final byte[] CONTENT = {1, 2, 3};

    @TempDir
    private Path directory;

    @Test
    void theTargetIsNotVisibleBeforeItIsComplete() throws Exception {
        Path target = directory.resolve("target");

        try (TemporaryFile file = TemporaryFile.forOwner(target, ".test")) {
            file.out().write(CONTENT);
            assertThat(target).doesNotExist();
            file.moveToNewTarget();
        }

        assertThat(target).hasBinaryContent(CONTENT);
        assertFiles(target);
    }

    @Test
    void theTemporaryFileIsDeletedIfItIsNotMoved() throws Exception {
        try (TemporaryFile file = TemporaryFile.withDefaultPermissions(directory.resolve("target"), ".test")) {
            file.out().write(CONTENT);
        }

        assertFiles();
    }

    @Test
    void aTargetThatIsCreatedInTheMeantimeIsKept() throws Exception {
        Path target = directory.resolve("target");

        try (TemporaryFile file = TemporaryFile.forOwner(target, ".test")) {
            file.out().write(CONTENT);
            Files.writeString(target, "other");

            assertThatThrownBy(file::moveToNewTarget).isInstanceOf(FileAlreadyExistsException.class);
        }

        assertThat(target).hasContent("other");
        assertFiles(target);
    }

    @Test
    void onlyOneOfSeveralNewFilesIsMoved() throws Exception {
        for (int round = 0; round < 20; round++) {
            Path target = directory.resolve("target" + round);

            int moved = Concurrently.successes(() -> {
                try (TemporaryFile file = TemporaryFile.forOwner(target, ".test")) {
                    file.out().write(CONTENT);
                    file.moveToNewTarget();
                }
            });

            assertThat(moved).as("round %d", round).isEqualTo(1);
        }
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files).as("no temporary file is left").hasSize(20);
        }
    }

    /**
     * The zip file system has POSIX permissions, but no hard links, as FAT on Linux. On Windows it does not accept
     * permissions when a file is created.
     */
    @Test
    void aFileSystemWithoutHardLinksIsSupported() throws Exception {
        Path zip = directory.resolve("files.zip");
        try (FileSystem zipFs =
                FileSystems.newFileSystem(zip, Map.of("create", "true", "enablePosixFileAttributes", "true"))) {
            Path target = zipFs.getPath("/target");

            try (TemporaryFile file = TemporaryFile.withDefaultPermissions(target, ".test")) {
                file.out().write(CONTENT);
                file.moveToNewTarget();
            }
            try (TemporaryFile file = TemporaryFile.withDefaultPermissions(target, ".test")) {
                file.out().write(new byte[] {4});
                assertThatThrownBy(file::moveToNewTarget).isInstanceOf(FileAlreadyExistsException.class);
            }

            assertThat(Files.readAllBytes(target)).isEqualTo(CONTENT);
            try (Stream<Path> files = Files.list(zipFs.getPath("/"))) {
                assertThat(files).containsExactly(target);
            }
        }
    }

    /** Another program can have created a file with the same name, after the file was moved. */
    @Test
    void aFileWithTheSameNameIsKeptAfterTheMove() throws Exception {
        Path target = directory.resolve("target");
        Path temporary;

        try (TemporaryFile file = TemporaryFile.forOwner(target, ".test")) {
            try (Stream<Path> files = Files.list(directory)) {
                temporary = files.findFirst().orElseThrow();
            }
            file.out().write(CONTENT);
            file.moveToNewTarget();
            Files.writeString(temporary, "other");
        }

        assertThat(temporary).hasContent("other");
        assertFiles(target, temporary);
    }

    @Test
    void anExistingTargetIsReplaced() throws Exception {
        Path target = Files.writeString(directory.resolve("target"), "old");

        try (TemporaryFile file = TemporaryFile.withDefaultPermissions(target, ".test")) {
            file.out().write(CONTENT);
            file.replaceTarget();
        }

        assertThat(target).hasBinaryContent(CONTENT);
        assertFiles(target);
    }

    /**
     * Such as a search indexer that reads the new file. {@code java.io} opens it without {@code FILE_SHARE_DELETE}, as
     * other programs can, so Windows gives ERROR_SHARING_VIOLATION.
     */
    @Test
    @EnabledOnOs(OS.WINDOWS)
    void waitsWhileAnotherProgramHasTheNewFileOpen() throws Exception {
        Path target = directory.resolve("target");

        try (TemporaryFile file = TemporaryFile.forOwner(target, ".test")) {
            file.out().write(CONTENT);
            InputStream open = new FileInputStream(temporaryFile().toFile());
            CompletableFuture<Void> closing = CompletableFuture.runAsync(() -> {
                try {
                    Thread.sleep(200);
                    open.close();
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            file.moveToNewTarget();
            closing.join();
        }

        assertThat(target).hasBinaryContent(CONTENT);
        assertFiles(target);
    }

    @Test
    @EnabledOnOs(OS.WINDOWS)
    void failsIfAnotherProgramKeepsTheNewFileOpen() throws Exception {
        Path target = directory.resolve("target");

        try (TemporaryFile file = TemporaryFile.forOwner(target, ".test")) {
            file.out().write(CONTENT);
            try (InputStream open = new FileInputStream(temporaryFile().toFile())) {
                long start = System.nanoTime();
                assertThatThrownBy(file::moveToNewTarget).isExactlyInstanceOf(FileSystemException.class);
                assertThat(System.nanoTime() - start).as("waited").isGreaterThan(900_000_000L);
            }
        }

        assertFiles();
    }

    private Path temporaryFile() throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            return files.filter(path -> path.getFileName().toString().endsWith(".tmp"))
                    .findFirst()
                    .orElseThrow();
        }
    }

    private void assertFiles(Path... expected) throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files).containsExactlyInAnyOrder(expected);
        }
    }
}
