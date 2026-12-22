package io.github.avec112.security.demo.crypto;

import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

/** Demonstrates Shamir's Secret Sharing from commons-security-core. */
@Command(
        name = "shamir",
        description = "Splits a secret into shares, and combines them again.",
        mixinStandardHelpOptions = true,
        subcommands = {ShamirSplitCommand.class, ShamirCombineCommand.class, ShamirInfoCommand.class})
public class ShamirCommand implements Runnable {
    @Spec
    private CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }
}
