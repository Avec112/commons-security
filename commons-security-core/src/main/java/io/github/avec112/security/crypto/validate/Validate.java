package io.github.avec112.security.crypto.validate;

import java.util.Objects;
import java.util.function.Supplier;
import org.apache.commons.lang3.StringUtils;

public class Validate {

    private Validate() {}

    public static void nonBlank(String argument, Supplier<? extends IllegalArgumentException> exceptionSupplier) {
        Objects.requireNonNull(exceptionSupplier, "Argument exceptionSupplier cannot be null");
        if (StringUtils.isBlank(argument)) {
            throw exceptionSupplier.get();
        }
    }

    public static void nonNull(Object argument, String argumentName) {
        org.apache.commons.lang3.Validate.notBlank(argumentName, "Argument argumentName cannot be null or blank");
        if (argument == null) {
            throw new NullPointerException("Argument " + argumentName + " cannot be null");
        }
    }

    public static void nonNull(Object argument, Supplier<? extends NullPointerException> exceptionSupplier) {
        Objects.requireNonNull(exceptionSupplier, "Argument exceptionSupplier cannot be null");
        if (argument == null) {
            throw exceptionSupplier.get();
        }
    }
}
