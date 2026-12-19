package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.aes.AesCipher;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

/** Demonstrates AES-GCM decryption from commons-security-core. */
@Command(
        name = "aes-decrypt",
        description = "Decrypts text or a file using AES-GCM and a password or AES keys.",
        mixinStandardHelpOptions = true)
public class AesDecryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @ArgGroup(multiplicity = "1")
    private Input input;

    @Option(
            names = {"--out", "-o"},
            description = "File for the result of --in. Cannot exist.")
    private Path out;

    @ArgGroup(multiplicity = "1")
    private SecretOption secret;

    @Option(
            names = {"--associated-data"},
            defaultValue = "",
            description = "The same text as given to aes-encrypt, if any.")
    private String associatedData;

    static class Input {
        @Option(
                names = {"--cipher", "-c"},
                required = true,
                description = "The ciphertext to decrypt, as printed by aes-encrypt.")
        private String cipher;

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
        // The key size is read from the encrypted data
        AesCipher aesCipher =
                AesCipher.withDefaults().withAssociatedData(associatedData.getBytes(StandardCharsets.UTF_8));
        if (input.file != null) {
            OutputFile.create(out, input.file, (source, target) -> {
                if (secret.isKeyRing()) {
                    aesCipher.decrypt(source, target, secret.loadKeyRing());
                } else if (secret.isKey()) {
                    aesCipher.decrypt(source, target, secret.loadKey());
                } else {
                    aesCipher.decrypt(source, target, secret.toPassword());
                }
            });
            spec.commandLine().getOut().println("Decrypted file: " + out);
            return 0;
        }
        // Alternative CryptoUtil.aesDecrypt(cipherText, password) or CryptoUtil.aesDecrypt(cipherText, key)
        CipherText cipherText = new CipherText(input.cipher);
        PlainText plainText;
        if (secret.isKeyRing()) {
            plainText = aesCipher.decrypt(cipherText, secret.loadKeyRing());
        } else if (secret.isKey()) {
            plainText = aesCipher.decrypt(cipherText, secret.loadKey());
        } else {
            plainText = aesCipher.decrypt(cipherText, secret.toPassword());
        }
        spec.commandLine().getOut().println("Decrypted: " + plainText.getValue());
        return 0;
    }
}
