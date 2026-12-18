package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.rsa.RsaCipher;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates RSA encryption from commons-security-core. */
@Command(
        name = "rsa-encrypt",
        description = "Encrypts text with RSA-OAEP. Only for short texts, use hybrid-encrypt for others.",
        mixinStandardHelpOptions = true)
public class RsaEncryptCommand implements Callable<Integer> {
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
        PublicKey key = KeyStorageUtil.loadPublicKey(publicKey, KeyAlgorithm.RSA);
        // Alternative CryptoUtil.rsaEncrypt(plainText, key);
        CipherText cipherText = RsaCipher.withDefaults().encrypt(new PlainText(text), key);
        spec.commandLine().getOut().println("Encrypted: " + cipherText.getValue());
        return 0;
    }
}
