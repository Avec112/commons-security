package io.github.avec112.security.demo.crypto;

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
        description =
                "Signs text with RSASSA-PSS, ECDSA, Ed25519, ML-DSA-65 with Ed25519 or ML-DSA-87, depending on the key.",
        mixinStandardHelpOptions = true)
public class SignCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--text", "-t"},
            required = true,
            description = "The text to sign.")
    private String text;

    @Mixin
    private PrivateKeyOption privateKey;

    @Override
    public Integer call() throws Exception {
        PrivateKey key = privateKey.load();
        // Alternative CryptoUtil.sign(text, key)
        byte[] signature = SignatureUtil.sign(text, key);
        spec.commandLine().getOut().println("Signature: " + EncodingUtil.base64Encode(signature));
        return 0;
    }
}
