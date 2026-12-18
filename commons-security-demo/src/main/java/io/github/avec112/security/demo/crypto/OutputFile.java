package io.github.avec112.security.demo.crypto;

import java.nio.file.Files;
import java.nio.file.Path;

/** Files written by the demo never replace existing ones, since a lost key or file cannot be recreated. */
final class OutputFile {

    private OutputFile() {}

    static void requireNew(Path file) {
        if (Files.exists(file)) {
            throw new IllegalArgumentException("The file already exists: " + file);
        }
    }
}
