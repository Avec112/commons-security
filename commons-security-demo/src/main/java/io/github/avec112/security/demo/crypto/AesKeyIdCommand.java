package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.aes.KeyRing;
import io.github.avec112.security.crypto.domain.CipherText;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates how to find which key data is encrypted with, for example before an old key is removed. */
@Command(
        name = "aes-key-id",
        description = "Prints the id of the key that text is encrypted with. The text is not decrypted.",
        mixinStandardHelpOptions = true)
public class AesKeyIdCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--cipher", "-c"},
            required = true,
            description = "The ciphertext, as printed by aes-encrypt with --key or --key-file.")
    private String cipher;

    @Override
    public Integer call() throws Exception {
        String result = KeyRing.keyIdOf(new CipherText(cipher))
                .map(id -> "Key id: " + id)
                .orElse("No key id, since the text is encrypted without a key ring");
        spec.commandLine().getOut().println(result);
        return 0;
    }
}
