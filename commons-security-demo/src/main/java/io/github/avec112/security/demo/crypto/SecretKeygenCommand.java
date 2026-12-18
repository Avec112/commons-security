package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates generation and storage of secret keys from commons-security-core. */
@Command(
        name = "secret-keygen",
        description = "Generates a 256-bit AES or HMAC key and saves it to a file.",
        mixinStandardHelpOptions = true)
public class SecretKeygenCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--out", "-o"},
            required = true,
            description = "File to save the key to. Cannot exist.")
    private Path out;

    @Option(
            names = {"--type"},
            defaultValue = "AES",
            description = "Valid values: ${COMPLETION-CANDIDATES}. Default: ${DEFAULT-VALUE}.")
    private Type type;

    enum Type {
        AES,
        HMAC
    }

    @Override
    public Integer call() throws Exception {
        OutputFile.requireNew(out);
        // Alternative KeyStorageUtil.saveAesKeyEncrypted and saveHmacKeyEncrypted, which use a password
        if (type == Type.AES) {
            KeyStorageUtil.saveAesKey(KeyGeneratorUtil.generateAesKey(), out);
        } else {
            KeyStorageUtil.saveHmacKey(KeyGeneratorUtil.generateHmacKey(), out);
        }
        spec.commandLine().getErr().println("Warning: the key is not encrypted. Keep the file secret.");
        spec.commandLine().getOut().println("Generated: " + out);
        return 0;
    }
}
