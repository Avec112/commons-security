package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates hybrid encryption from commons-security-core. */
@Command(
        name = "hybrid-encrypt",
        description = "Encrypts text with a random AES key, which is encrypted with RSA. Prints JSON.",
        mixinStandardHelpOptions = true)
public class HybridEncryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--text", "-t"},
            required = true,
            description = "The plaintext to encrypt. There is no size limit, unlike with rsa-encrypt.")
    private String text;

    @Option(
            names = {"--public-key"},
            required = true,
            description = "Public key file (PEM), as made by keygen.")
    private Path publicKey;

    @Mixin
    private AssociatedDataOption associatedData;

    @Override
    public Integer call() throws Exception {
        PublicKey key = KeyStorageUtil.loadPublicKey(publicKey);
        // Alternative HybridCipher, which also encrypts bytes
        HybridEncryptionResult result = CryptoUtil.hybridEncrypt(new PlainText(text), key, associatedData.value());
        // Only JSON, so the output can be redirected to a file
        spec.commandLine().getOut().println(result.toJson());
        return 0;
    }
}
