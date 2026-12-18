package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Share;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/** Recreates a secret from its shares. */
@Command(
        name = "combine",
        description = "Recreates the secret from its shares. With too few shares, the result is wrong.",
        mixinStandardHelpOptions = true)
public class ShamirCombineCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Parameters(arity = "2..*", paramLabel = "SHARE", description = "The shares, as printed by split.")
    private List<String> shares;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.getShamirSecret(shares);
        Secret secret = Shamir.getSecret(shares.stream().map(Share::new).toArray(Share[]::new));
        spec.commandLine().getOut().println("Secret: " + secret.getValue());
        return 0;
    }
}
