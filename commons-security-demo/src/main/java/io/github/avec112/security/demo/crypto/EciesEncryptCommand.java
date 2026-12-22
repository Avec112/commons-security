package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates ECIES encryption from commons-security-core. */
@Command(
        name = "ecies-encrypt",
        description = "Encrypts text with ECIES and an EC key.",
        mixinStandardHelpOptions = true)
public class EciesEncryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--text", "-t"},
            required = true,
            description = "The plaintext to encrypt.")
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
        // Alternative EciesCipher, which also encrypts bytes
        CipherText cipherText = CryptoUtil.eciesEncrypt(new PlainText(text), key, associatedData.value());
        spec.commandLine().getOut().println("Encrypted: " + cipherText.getValue());
        return 0;
    }
}
