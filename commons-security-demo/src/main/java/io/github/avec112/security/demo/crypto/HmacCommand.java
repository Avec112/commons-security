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

/** Demonstrates HMAC from commons-security-core. */
@Command(
        name = "hmac",
        description = "Creates an HMAC of text, for those who have the same key.",
        mixinStandardHelpOptions = true)
public class HmacCommand implements Callable<Integer> {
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

    @Override
    public Integer call() throws Exception {
        SecretKey key = KeyStorageUtil.loadHmacKey(keyFile);
        // Alternative CryptoUtil.hmac(text, key)
        byte[] hmac = HmacUtil.hmac(text, key);
        spec.commandLine().getOut().println("HMAC: " + EncodingUtil.base64Encode(hmac));
        return 0;
    }
}
