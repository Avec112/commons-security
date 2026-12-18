package io.github.avec112.security.demo.crypto;

import java.io.BufferedInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;

/** Files written by the demo never replace existing ones, since a lost key or file cannot be recreated. */
final class OutputFile {

    interface StreamOperation {
        void run(InputStream in, OutputStream out) throws Exception;
    }

    private OutputFile() {}

    static void requireNew(Path file) {
        if (Files.exists(file)) {
            throw new IllegalArgumentException("The file already exists: " + file);
        }
    }

    /** Creates a file from another one. Nothing is left if it fails, since the result would be incomplete. */
    static void create(Path file, Path source, StreamOperation operation) throws Exception {
        requireNew(file);
        try (InputStream in = new BufferedInputStream(Files.newInputStream(source))) {
            Files.createFile(file); // outside the next block, so that only our own file is deleted
            try (OutputStream out = Files.newOutputStream(file)) {
                operation.run(in, out);
            } catch (Exception e) {
                Files.deleteIfExists(file);
                throw e;
            }
        }
    }
}
