package io.github.avec112.security.internal;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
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

    private void assertFiles(Path... expected) throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files).containsExactlyInAnyOrder(expected);
        }
    }
}
