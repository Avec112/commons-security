package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.ecc.EciesCipher;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates ECIES decryption from commons-security-core. */
@Command(
        name = "ecies-decrypt",
        description = "Decrypts text with ECIES and an EC key.",
        mixinStandardHelpOptions = true)
public class EciesDecryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--cipher", "-c"},
            required = true,
            description = "The ciphertext to decrypt, as printed by ecies-encrypt.")
    private String cipher;

    @Mixin
    private PrivateKeyOption privateKey;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.eciesDecrypt(cipherText, key);
        PlainText plainText =
                EciesCipher.withDefaults().decrypt(new CipherText(cipher), privateKey.load(KeyAlgorithm.EC));
        spec.commandLine().getOut().println("Decrypted: " + plainText.getValue());
        return 0;
    }
}
