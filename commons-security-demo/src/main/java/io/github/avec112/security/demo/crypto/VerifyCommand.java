package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import io.github.avec112.security.encoding.EncodingUtil;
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
            names = {"--algorithm", "-a"},
            required = true,
            description = "The algorithm of the key. Valid values: ${COMPLETION-CANDIDATES}.")
    private KeyAlgorithm algorithm;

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
        PublicKey key = KeyStorageUtil.loadPublicKey(publicKey, algorithm);
        byte[] signatureBytes = EncodingUtil.base64Decode(signature);
        // The same methods are available in CryptoUtil
        boolean valid =
                switch (algorithm) {
                    case RSA -> SignatureUtil.verify(signatureBytes, text, key);
                    case EC -> SignatureUtil.verifyEcdsa(signatureBytes, text, key);
                    case ED25519 -> SignatureUtil.verifyEd25519(signatureBytes, text, key);
                };
        spec.commandLine().getOut().println(valid ? "The signature is valid" : "The signature is NOT valid");
        return valid ? 0 : 1;
    }
}
