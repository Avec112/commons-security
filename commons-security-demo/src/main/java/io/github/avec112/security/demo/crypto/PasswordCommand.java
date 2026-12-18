package io.github.avec112.security.demo.crypto;

import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

/** Demonstrates password encoding from commons-security-core. */
@Command(
        name = "password",
        description = "Encodes, checks and upgrades stored passwords.",
        mixinStandardHelpOptions = true,
        subcommands = {PasswordEncodeCommand.class, PasswordMatchesCommand.class, PasswordUpgradeCommand.class})
public class PasswordCommand implements Runnable {
    @Spec
    private CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }
}
