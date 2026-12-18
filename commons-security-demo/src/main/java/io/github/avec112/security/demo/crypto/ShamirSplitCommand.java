package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Shares;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Splits a secret into shares. */
@Command(
        name = "split",
        description = "Splits a secret into shares, printed one per line.",
        mixinStandardHelpOptions = true)
public class ShamirSplitCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--secret", "-s"},
            required = true,
            interactive = true,
            arity = "0..1",
            prompt = "Secret: ",
            description = "The secret to split. Leave out the value to be asked for it.")
    private String secret;

    @Option(
            names = {"--shares", "-n"},
            required = true,
            description = "The number of shares to make.")
    private int total;

    @Option(
            names = {"--threshold", "-k"},
            required = true,
            description = "The number of shares needed to recreate the secret.")
    private int threshold;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.getShamirShares(secret, total, threshold);
        Shares shares = Shamir.getShares(new Secret(secret), total, threshold);
        shares.forEach(share -> spec.commandLine().getOut().println(share.getValue()));
        return 0;
    }
}
