package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.domain.RecoveryCode;
import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Share;
import io.github.avec112.security.crypto.shamir.Shares;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine.ArgGroup;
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

    @ArgGroup(multiplicity = "1")
    private Input input;

    static class Input {
        @Option(
                names = {"--secret", "-s"},
                required = true,
                interactive = true,
                arity = "0..1",
                prompt = "Secret: ",
                description = "The secret to split. Leave out the value to be asked for it.")
        private String secret;

        @Option(
                names = {"--in", "-i"},
                required = true,
                description = "A file to split instead, such as a key.")
        private Path file;
    }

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

    @Option(
            names = {"--recovery-codes", "-r"},
            description =
                    "Encrypt each share with its own recovery code, and print the code before the encrypted share.")
    private boolean recoveryCodes;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.splitSecret(secret, total, threshold);
        Shares shares = input.file == null
                ? Shamir.splitSecret(new Secret(input.secret), total, threshold)
                : Shamir.splitSecret(Files.readAllBytes(input.file), total, threshold);
        for (Share share : shares) {
            spec.commandLine().getOut().println(recoveryCodes ? encrypted(share) : share.getValue());
        }
        return 0;
    }

    /** An application stores the encrypted share, and shows the code once, to be written on paper. */
    private static String encrypted(Share share) throws Exception {
        RecoveryCode code = RecoveryCode.generate();
        CipherText cipherText = CryptoUtil.aesEncrypt(new PlainText(share.getValue()), code.toPassword());
        return code.getValue() + " " + cipherText.getValue();
    }
}
