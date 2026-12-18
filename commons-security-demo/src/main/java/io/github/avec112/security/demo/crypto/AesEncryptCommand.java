package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

/** Demonstrates AES-GCM encryption from commons-security-core. */
@Command(
        name = "aes-encrypt",
        description = "Encrypts text or a file using AES-GCM with PBKDF2-derived key.",
        mixinStandardHelpOptions = true)
public class AesEncryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @ArgGroup(multiplicity = "1")
    private Input input;

    @Option(
            names = {"--out", "-o"},
            description = "File for the result of --in. Cannot exist.")
    private Path out;

    @Option(
            names = {"--key-size"},
            defaultValue = "256",
            description = "AES key size in bits: 128, 192 or 256. Default: ${DEFAULT-VALUE}.")
    private int keySize;

    @Mixin
    private PasswordOption password;

    static class Input {
        @Option(
                names = {"--text", "-t"},
                required = true,
                description = "The plaintext to encrypt.")
        private String text;

        @Option(
                names = {"--in", "-i"},
                required = true,
                description = "A file to use instead. Requires --out.")
        private Path file;
    }

    @Override
    public Integer call() throws Exception {
        if ((input.file == null) != (out == null)) {
            throw new ParameterException(spec.commandLine(), "--in and --out must be used together");
        }
        AesCipher aesCipher = AesCipher.withDefaults().withKeySize(AesKeySize.getKeySize(keySize));
        if (input.file != null) {
            OutputFile.requireNew(out);
            Files.write(out, aesCipher.encrypt(Files.readAllBytes(input.file), password.toPassword()));
            spec.commandLine().getOut().println("Encrypted file: " + out);
            return 0;
        }
        // Alternative CryptoUtil.aesEncrypt(plainText, password);
        CipherText cipherText = aesCipher.encrypt(new PlainText(input.text), password.toPassword());
        spec.commandLine().getOut().println("Encrypted: " + cipherText.getValue());
        return 0;
    }
}
