package io.github.avec112.security.crypto.error;

import java.util.List;

/**
 * Thrown when more than one argument fails validation. The individual failures are available from
 * {@link #getFailures()} and as suppressed exceptions.
 */
public class MultipleMissingArgumentsException extends RuntimeException {

    private final transient List<Throwable> failures;

    public MultipleMissingArgumentsException(String heading, List<? extends Throwable> failures) {
        super(heading + " (" + failures.size() + " failures): " + failures);
        this.failures = List.copyOf(failures);
        this.failures.forEach(this::addSuppressed);
    }

    public List<Throwable> getFailures() {
        return failures;
    }
}
