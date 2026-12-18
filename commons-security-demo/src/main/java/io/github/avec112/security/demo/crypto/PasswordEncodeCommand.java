package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.password.PasswordEncoderType;
import io.github.avec112.security.crypto.password.PasswordEncoderUtil;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Encodes a password, so it can be stored safely. */
@Command(name = "encode", description = "Encodes a password for storage.", mixinStandardHelpOptions = true)
public class PasswordEncodeCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--type"},
            defaultValue = "ARGON2",
            description = "Valid values: ${COMPLETION-CANDIDATES}. Default: ${DEFAULT-VALUE}.")
    private PasswordEncoderType type;

    @Mixin
    private PasswordOption password;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.encodePassword(password), which always uses Argon2
        String encoded = PasswordEncoderUtil.encode(password.toPassword().getValue(), type);
        spec.commandLine().getOut().println("Encoded: " + encoded);
        return 0;
    }
}
