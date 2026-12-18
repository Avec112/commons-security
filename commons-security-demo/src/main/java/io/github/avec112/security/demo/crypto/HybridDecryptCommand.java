package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.hybrid.HybridCipher;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates hybrid decryption from commons-security-core. */
@Command(
        name = "hybrid-decrypt",
        description = "Decrypts the JSON from hybrid-encrypt.",
        mixinStandardHelpOptions = true)
public class HybridDecryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--in", "-i"},
            required = true,
            description = "File with the JSON printed by hybrid-encrypt.")
    private Path in;

    @Mixin
    private PrivateKeyOption privateKey;

    @Override
    public Integer call() throws Exception {
        HybridEncryptionResult result = HybridEncryptionResult.fromJson(Files.readString(in));
        // Alternative CryptoUtil.hybridDecrypt(result, key);
        PlainText plainText = HybridCipher.withDefaults().decrypt(result, privateKey.load(KeyAlgorithm.RSA));
        spec.commandLine().getOut().println("Decrypted: " + plainText.getValue());
        return 0;
    }
}
