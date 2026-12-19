package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.pq.PostQuantumCipher;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates post-quantum decryption from commons-security-core. */
@Command(name = "pq-decrypt", description = "Decrypts text from pq-encrypt.", mixinStandardHelpOptions = true)
public class PqDecryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--cipher", "-c"},
            required = true,
            description = "The ciphertext to decrypt, as printed by pq-encrypt.")
    private String cipher;

    @Mixin
    private PrivateKeyOption privateKey;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.postQuantumDecrypt(cipherText, key);
        PlainText plainText = PostQuantumCipher.withDefaults().decrypt(new CipherText(cipher), privateKey.load());
        spec.commandLine().getOut().println("Decrypted: " + plainText.getValue());
        return 0;
    }
}
