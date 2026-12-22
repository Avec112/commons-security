package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.RecoveryCode;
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
            names = {"--recovery-code", "-r"},
            description = "The recovery code of an encrypted share. Repeat it in the same order as the shares.")
    private List<String> recoveryCodes = List.of();

    @Option(
            names = {"--out", "-o"},
            description = "File to write the secret to, instead of printing it. Cannot exist.")
    private Path out;

    @Override
    public Integer call() throws Exception {
        Share[] parts = readShares();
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

    private Share[] readShares() throws Exception {
        if (!recoveryCodes.isEmpty() && recoveryCodes.size() != shares.size()) {
            throw new IllegalArgumentException("Give one recovery code for each share");
        }
        Share[] parts = new Share[shares.size()];
        for (int i = 0; i < parts.length; i++) {
            String value = shares.get(i);
            if (!recoveryCodes.isEmpty()) {
                RecoveryCode code = RecoveryCode.parse(recoveryCodes.get(i));
                value = CryptoUtil.aesDecrypt(new CipherText(value), code.toPassword())
                        .getValue();
            }
            parts[i] = new Share(value);
        }
        return parts;
    }
}
