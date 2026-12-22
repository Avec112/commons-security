package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Shamir.ShareMetadata;
import io.github.avec112.security.crypto.shamir.Share;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;

@Command(
        name = "info",
        description = "Prints the set and number of a share, and how many shares are needed.",
        mixinStandardHelpOptions = true)
public class ShamirInfoCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Parameters(paramLabel = "SHARE", description = "The share, as printed by split.")
    private String share;

    @Override
    public Integer call() {
        ShareMetadata metadata = Shamir.getShareMetadata(new Share(share));
        spec.commandLine().getOut().println("Set: " + metadata.getShortSetId());
        spec.commandLine().getOut().println("Share: " + metadata.getIndex());
        spec.commandLine().getOut().println("Needed: " + metadata.getThreshold());
        return 0;
    }
}
