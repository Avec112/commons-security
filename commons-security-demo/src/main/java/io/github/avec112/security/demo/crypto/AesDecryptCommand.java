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
 * Demonstrates AES-GCM decryption from commons-security-core.
 */
@Command(
        name = "aes-decrypt",
        description = "Decrypts cipher using AES-GCM with PBKDF2-derived key.",
        mixinStandardHelpOptions = true)
public class AesDecryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--cipher", "-c"},
            required = true,
            description = "The ciphertext to decrypt, as printed by aes-encrypt.")
    private String cipher;

    @Mixin
    private PasswordOption password;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.aesDecrypt(cipherText, password);
        PlainText plainText = AesCipher.withDefaults().decrypt(new CipherText(cipher), password.toPassword());
        spec.commandLine().getOut().println("Decrypted: " + plainText.getValue());
        return 0;
    }
}
