package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.Password;
import java.io.IOException;
import java.nio.file.Path;
import javax.crypto.SecretKey;
import picocli.CommandLine.Option;

/** Either a password or a file with an AES key. Use it as an {@code ArgGroup} where one of them is required. */
class SecretOption {
    @Option(
            names = {"--password", "-p"},
            required = true,
            interactive = true,
            arity = "0..1",
            prompt = "Password: ",
            description =
                    "The password. Leave out the value to be asked for it, which keeps it out of the shell history.")
    private String password;

    @Option(
            names = {"--key-file"},
            required = true,
            description = "A file with an AES key to use instead, as made by secret-keygen.")
    private Path keyFile;

    boolean isKey() {
        return keyFile != null;
    }

    Password toPassword() {
        return new Password(password);
    }

    SecretKey loadKey() throws IOException {
        return KeyStorageUtil.loadAesKey(keyFile);
    }
}
