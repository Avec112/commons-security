package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.CryptoUtil;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Upgrades an encoded password, typically when the user logs in. */
@Command(
        name = "upgrade",
        description = "Encodes a password again with Argon2, if it uses another type or weaker parameters.",
        mixinStandardHelpOptions = true)
public class PasswordUpgradeCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--encoded", "-e"},
            required = true,
            description = "The encoded password. Use single quotes, since it contains $.")
    private String encoded;

    @Mixin
    private PasswordOption password;

    @Override
    public Integer call() throws Exception {
        if (!CryptoUtil.needsPasswordUpgrade(encoded)) {
            spec.commandLine().getOut().println("No upgrade needed");
            return 0;
        }
        String upgraded = CryptoUtil.upgradePassword(password.toPassword().getValue(), encoded);
        spec.commandLine().getOut().println("Encoded: " + upgraded);
        return 0;
    }
}
