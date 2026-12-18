package io.github.avec112.security.crypto.validate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.avec112.security.crypto.error.BlankPlainTextException;
import io.github.avec112.security.crypto.error.MissingPublicKeyException;
import io.github.avec112.security.crypto.error.MultipleMissingArgumentsException;
import org.junit.jupiter.api.Test;

class ValidateTest {

    @Test
    void allCollectsEveryFailure() {
        MultipleMissingArgumentsException e = assertThrows(
                MultipleMissingArgumentsException.class,
                () -> Validate.all(
                        () -> Validate.nonNull(null, MissingPublicKeyException::new),
                        () -> Validate.nonBlank("ok", BlankPlainTextException::new),
                        () -> Validate.nonBlank(" ", BlankPlainTextException::new)));

        assertThat(e.getFailures())
                .hasExactlyElementsOfTypes(MissingPublicKeyException.class, BlankPlainTextException.class);
        assertThat(e.getSuppressed()).containsExactlyElementsOf(e.getFailures());
        assertThat(e).hasMessageStartingWith("Validation errors (2 failures)");
    }

    @Test
    void allRethrowsSingleFailure() {
        assertThrows(
                MissingPublicKeyException.class,
                () -> Validate.all(() -> Validate.nonNull(null, MissingPublicKeyException::new)));
    }
}
