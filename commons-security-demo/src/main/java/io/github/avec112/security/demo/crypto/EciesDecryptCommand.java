package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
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

    @Mixin
    private AssociatedDataOption associatedData;

    @Override
    public Integer call() throws Exception {
        // Alternative EciesCipher, which also decrypts bytes
        PlainText plainText =
                CryptoUtil.eciesDecrypt(new CipherText(cipher), privateKey.load(), associatedData.value());
        spec.commandLine().getOut().println("Decrypted: " + plainText.getValue());
        return 0;
    }
}
