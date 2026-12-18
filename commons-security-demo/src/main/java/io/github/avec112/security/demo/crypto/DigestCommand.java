package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.digest.DigestAlgorithm;
import io.github.avec112.security.crypto.digest.DigestUtil;
import io.github.avec112.security.encoding.EncodingUtil;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.Callable;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.Spec;

/** Demonstrates message digests from commons-security-core. */
@Command(name = "digest", description = "Creates a digest (hash) of text or a file.", mixinStandardHelpOptions = true)
public class DigestCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @ArgGroup(multiplicity = "1")
    private Input input;

    static class Input {
        @Option(
                names = {"--text", "-t"},
                required = true,
                description = "The text to digest.")
        private String text;

        @Option(
                names = {"--in", "-i"},
                required = true,
                description = "A file to digest instead.")
        private Path file;
    }

    @Option(
            names = {"--algorithm", "-a"},
            defaultValue = "SHA_512_256",
            description = "Valid values: ${COMPLETION-CANDIDATES}. Default: ${DEFAULT-VALUE}.")
    private DigestAlgorithm algorithm;

    @Option(
            names = {"--format", "-f"},
            defaultValue = "HEX",
            description = "Valid values: ${COMPLETION-CANDIDATES}. Default: ${DEFAULT-VALUE}.")
    private Format format;

    enum Format {
        HEX,
        BASE64
    }

    @Override
    public Integer call() throws Exception {
        // Alternative CryptoUtil.hexDigest(text) or CryptoUtil.base64Digest(text), which always use SHA-512/256
        byte[] digest = input.file == null ? DigestUtil.digest(input.text, algorithm) : digestFile();
        String encoded = format == Format.HEX ? EncodingUtil.hexEncode(digest) : EncodingUtil.base64Encode(digest);
        spec.commandLine().getOut().println("Digest: " + encoded);
        return 0;
    }

    private byte[] digestFile() throws Exception {
        try (InputStream in = Files.newInputStream(input.file)) {
            return DigestUtil.digest(in, algorithm);
        }
    }
}
