package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.mac.HmacUtil;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import javax.crypto.SecretKey;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates verification of an HMAC from commons-security-core. */
@Command(
        name = "hmac-verify",
        description = "Verifies an HMAC. The exit code is 1 if it is not valid.",
        mixinStandardHelpOptions = true)
public class HmacVerifyCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--text", "-t"},
            required = true,
            description = "The text.")
    private String text;

    @Option(
            names = {"--key-file"},
            required = true,
            description = "A file with an HMAC key, as made by secret-keygen.")
    private Path keyFile;

    @Option(
            names = {"--hmac"},
            required = true,
            description = "The HMAC, as printed by hmac.")
    private String hmac;

    @Override
    public Integer call() throws Exception {
        SecretKey key = KeyStorageUtil.loadHmacKey(keyFile);
        // Alternative CryptoUtil.verifyHmac(hmac, text, key)
        boolean valid = HmacUtil.verify(EncodingUtil.base64Decode(hmac), text, key);
        spec.commandLine().getOut().println(valid ? "The HMAC is valid" : "The HMAC is NOT valid");
        return valid ? 0 : 1;
    }
}
