package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Path;

/** Key files made with the keygen command. The private key is encrypted with {@link #PASSWORD}. */
record TestKeys(String privateKey, String publicKey) {

    static final String PASSWORD = "key password";

    static TestKeys generate(Path directory, String algorithm) {
        CliResult result = keygen(directory, algorithm);
        assertThat(result.exitCode()).as(result.err()).isZero();
        return new TestKeys(privateKey(directory, algorithm), publicKey(directory, algorithm));
    }

    static CliResult keygen(Path directory, String algorithm) {
        return CliResult.run(
                "crypto",
                "keygen",
                "--algorithm",
                algorithm,
                "--private-key",
                privateKey(directory, algorithm),
                "--public-key",
                publicKey(directory, algorithm),
                "--password",
                PASSWORD);
    }

    private static String privateKey(Path directory, String algorithm) {
        return directory.resolve(algorithm + ".pem").toString();
    }

    private static String publicKey(Path directory, String algorithm) {
        return directory.resolve(algorithm + ".pub.pem").toString();
    }
}
