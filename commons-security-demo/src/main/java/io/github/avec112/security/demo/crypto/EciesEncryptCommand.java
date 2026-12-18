package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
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

    @Override
    public Integer call() throws Exception {
        PublicKey key = KeyStorageUtil.loadPublicKey(publicKey, KeyAlgorithm.EC);
        // Alternative CryptoUtil.eciesEncrypt(plainText, key);
        CipherText cipherText = EciesCipher.withDefaults().encrypt(new PlainText(text), key);
        spec.commandLine().getOut().println("Encrypted: " + cipherText.getValue());
        return 0;
    }
}
