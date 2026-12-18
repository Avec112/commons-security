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
        description = "Generates a 256-bit AES key and saves it to a file.",
        mixinStandardHelpOptions = true)
public class SecretKeygenCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--out", "-o"},
            required = true,
            description = "File to save the key to. Cannot exist.")
    private Path out;

    @Override
    public Integer call() throws Exception {
        OutputFile.requireNew(out);
        // Alternative KeyStorageUtil.saveAesKeyEncrypted(key, password, out)
        KeyStorageUtil.saveAesKey(KeyGeneratorUtil.generateAesKey(), out);
        spec.commandLine().getErr().println("Warning: the key is not encrypted. Keep the file secret.");
        spec.commandLine().getOut().println("Generated: " + out);
        return 0;
    }
}
