package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.domain.Password;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.SecretKey;
import picocli.CommandLine.Option;

/** Either a password, a file with an AES key, or several files with ids. Use it as an {@code ArgGroup} where one of them is required. */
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

    @Option(
            names = {"--key"},
            required = true,
            paramLabel = "<id>=<file>",
            description =
                    "An id and a file with an AES key, to be able to replace the key later. Repeat the option for old"
                            + " keys. The first key is used to encrypt.")
    private Map<String, Path> keyFiles = new LinkedHashMap<>();

    boolean isKey() {
        return keyFile != null;
    }

    boolean isKeyRing() {
        return !keyFiles.isEmpty();
    }

    Password toPassword() {
        return new Password(password);
    }

    SecretKey loadKey() throws IOException, GeneralSecurityException {
        return KeyStorageUtil.loadAesKey(keyFile);
    }

    KeyRing loadKeyRing() throws IOException, GeneralSecurityException {
        KeyRing keys = null;
        for (Map.Entry<String, Path> entry : keyFiles.entrySet()) {
            SecretKey key = KeyStorageUtil.loadAesKey(entry.getValue());
            keys = keys == null ? KeyRing.of(entry.getKey(), key) : keys.withOldKey(entry.getKey(), key);
        }
        return keys;
    }
}
