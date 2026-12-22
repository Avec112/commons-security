package io.github.avec112.security.demo.crypto;

import java.nio.charset.StandardCharsets;
import picocli.CommandLine.Option;

/** The context that encrypted data is bound to. Empty is the same as none. */
class AssociatedDataOption {
    @Option(
            names = {"--associated-data"},
            defaultValue = "",
            description =
                    "Text that the data is bound to, such as a user id. Decrypting needs the same text as encrypting.")
    private String value;

    String value() {
        return value;
    }

    byte[] bytes() {
        return value.getBytes(StandardCharsets.UTF_8);
    }
}
