package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.domain.Password;
import picocli.CommandLine.Option;

/**
 * A required password. Without a value on the command line, the user is asked for it, so it does not end up in the
 * shell history.
 */
class PasswordOption {
    @Option(
            names = {"--password", "-p"},
            required = true,
            interactive = true,
            arity = "0..1",
            prompt = "Password: ",
            description =
                    "The password. Leave out the value to be asked for it, which keeps it out of the shell history.")
    private String value;

    Password toPassword() {
        return new Password(value);
    }
}
