package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.domain.Password;
import picocli.CommandLine.Option;

/** A password for an encrypted private key. The user is asked for it when the option has no value. */
class OptionalPasswordOption {
    @Option(
            names = {"--password", "-p"},
            interactive = true,
            arity = "0..1",
            prompt = "Password for the private key: ",
            description = "Password for the private key. Leave out the value to be asked for it.")
    private String value;

    boolean isGiven() {
        return value != null;
    }

    Password toPassword() {
        return new Password(value);
    }
}
