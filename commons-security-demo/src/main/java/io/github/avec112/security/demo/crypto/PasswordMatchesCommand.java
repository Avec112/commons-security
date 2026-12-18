package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.CryptoUtil;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Checks a password against an encoded one. */
@Command(
        name = "matches",
        description = "Checks a password against an encoded one. The exit code is 1 if it does not match.",
        mixinStandardHelpOptions = true)
public class PasswordMatchesCommand implements Callable<Integer> {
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
        boolean matches = CryptoUtil.matchesPassword(password.toPassword().getValue(), encoded);
        spec.commandLine().getOut().println(matches ? "The password matches" : "The password does NOT match");
        return matches ? 0 : 1;
    }
}
