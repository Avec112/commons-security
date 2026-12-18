package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.rsa.RsaCipher;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates RSA decryption from commons-security-core. */
@Command(name = "rsa-decrypt", description = "Decrypts text with RSA-OAEP.", mixinStandardHelpOptions = true)
public class RsaDecryptCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--cipher", "-c"},
            required = true,
            description = "The ciphertext to decrypt, as printed by rsa-encrypt.")
    private String cipher;

    @Mixin
    private PrivateKeyOption privateKey;

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.rsaDecrypt(cipherText, key);
        PlainText plainText =
                RsaCipher.withDefaults().decrypt(new CipherText(cipher), privateKey.load(KeyAlgorithm.RSA));
        spec.commandLine().getOut().println("Decrypted: " + plainText.getValue());
        return 0;
    }
}
