package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Share;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

/** Recreates a secret from its shares. */
@Command(
        name = "combine",
        description = "Recreates the secret from its shares. Fails with too few or wrong shares.",
        mixinStandardHelpOptions = true)
public class ShamirCombineCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Parameters(arity = "2..*", paramLabel = "SHARE", description = "The shares, as printed by split.")
    private List<String> shares;

    @Option(
            names = {"--out", "-o"},
            description = "File to write the secret to, instead of printing it. Cannot exist.")
    private Path out;

    @Override
    public Integer call() throws Exception {
        Share[] parts = shares.stream().map(Share::new).toArray(Share[]::new);
        if (out != null) {
            OutputFile.requireNew(out);
            Files.write(out, Shamir.combineSharesToBytes(parts));
            spec.commandLine().getOut().println("Secret written to: " + out);
            return 0;
        }
        // Alternative CryptoUtil.combineShares(shares);
        Secret secret = Shamir.combineShares(parts);
        spec.commandLine().getOut().println("Secret: " + secret.getValue());
        return 0;
    }
}
