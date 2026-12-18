package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.demo.CliResult;
import java.nio.file.Path;

/** Key files made with the keygen command. The private key is encrypted with {@link #PASSWORD}. */
record TestKeys(String privateKey, String publicKey) {

    static final String PASSWORD = "key password";

    static TestKeys generate(Path directory, String algorithm) {
        String privateKey = directory.resolve(algorithm + ".pem").toString();
        String publicKey = directory.resolve(algorithm + ".pub.pem").toString();
        CliResult result = CliResult.run(
                "crypto",
                "keygen",
                "--algorithm",
                algorithm,
                "--private-key",
                privateKey,
                "--public-key",
                publicKey,
                "--password",
                PASSWORD);
        assertThat(result.exitCode()).as(result.err()).isZero();
        return new TestKeys(privateKey, publicKey);
    }
}
