package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyStorageUtil;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Option;

/** A private key file, and the password when the file is encrypted. */
class PrivateKeyOption {
    @Option(names = "--private-key", required = true, description = "Private key file (PEM), as made by keygen.")
    private Path file;

    @Mixin
    private OptionalPasswordOption password;

    PrivateKey load(KeyAlgorithm algorithm) throws Exception {
        if (!Files.readString(file).contains("BEGIN ENCRYPTED PRIVATE KEY")) {
            return KeyStorageUtil.loadPrivateKey(file, algorithm);
        }
        if (!password.isGiven()) {
            throw new IllegalArgumentException("The private key is encrypted. Use --password.");
        }
        return KeyStorageUtil.loadPrivateKeyEncrypted(file, password.toPassword(), algorithm);
    }
}
