package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/**
 * Demonstrates AES-GCM encryption from commons-security-core.
 */
@Command(
        name = "aes-encrypt",
        description = "Encrypts text using AES-GCM with PBKDF2-derived key.",
        mixinStandardHelpOptions = true)
public class AesEncryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--text", "-t"},
            required = true,
            description = "The plaintext to encrypt.")
    private String text;

    @Mixin
    private PasswordOption password;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.aesEncrypt(plainText, password);
        CipherText cipherText = AesCipher.withDefaults().encrypt(new PlainText(text), password.toPassword());
        spec.commandLine().getOut().println("Encrypted: " + cipherText.getValue());
        return 0;
    }
}
