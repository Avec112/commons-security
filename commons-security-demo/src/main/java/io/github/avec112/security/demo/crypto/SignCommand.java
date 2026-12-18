package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import io.github.avec112.security.encoding.EncodingUtil;
import java.security.PrivateKey;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates digital signatures from commons-security-core. */
@Command(
        name = "sign",
        description = "Signs text with RSASSA-PSS, ECDSA or Ed25519, depending on the key.",
        mixinStandardHelpOptions = true)
public class SignCommand implements Callable<Integer> {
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
            description = "The text to sign.")
    private String text;

    @Mixin
    private PrivateKeyOption privateKey;

    @Override
    public Integer call() throws Exception {
        PrivateKey key = privateKey.load(algorithm);
        // The same methods are available in CryptoUtil
        byte[] signature =
                switch (algorithm) {
                    case RSA -> SignatureUtil.sign(text, key);
                    case EC -> SignatureUtil.signEcdsa(text, key);
                    case ED25519 -> SignatureUtil.signEd25519(text, key);
                };
        spec.commandLine().getOut().println("Signature: " + EncodingUtil.base64Encode(signature));
        return 0;
    }
}
