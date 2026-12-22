package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates verification of digital signatures from commons-security-core. */
@Command(
        name = "verify",
        description = "Verifies a signature. The exit code is 1 if it is not valid.",
        mixinStandardHelpOptions = true)
public class VerifyCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--text", "-t"},
            required = true,
            description = "The text that was signed.")
    private String text;

    @Option(
            names = {"--signature", "-s"},
            required = true,
            description = "The signature, as printed by sign.")
    private String signature;

    @Option(
            names = {"--public-key"},
            required = true,
            description = "Public key file (PEM), as made by keygen.")
    private Path publicKey;

    @Override
    public Integer call() throws Exception {
        PublicKey key = KeyStorageUtil.loadPublicKey(publicKey);
        byte[] signatureBytes = Base64Option.decode(spec, "--signature", signature);
        // Throws SignatureException if it is not valid, which gives exit code 1. CryptoUtil.verify() gives a boolean
        CryptoUtil.requireValidSignature(signatureBytes, text, key);
        spec.commandLine().getOut().println("The signature is valid");
        return 0;
    }
}
