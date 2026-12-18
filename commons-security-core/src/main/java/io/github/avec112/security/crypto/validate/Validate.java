package io.github.avec112.security.crypto.validate;

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import java.util.Objects;
import java.util.function.Supplier;
import org.apache.commons.lang3.StringUtils;

public class Validate {

    private static final int MINIMUM_RSA_BITS = 2048;
    private static final int MINIMUM_EC_BITS = 256;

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

    /**
     * Rejects RSA and EC keys that are too weak to protect new data. Other keys are accepted.
     *
     * @param key the public or private key
     * @throws InvalidKeyException if the key is too weak
     */
    public static void strongKey(Key key) throws InvalidKeyException {
        if (key instanceof RSAKey && ((RSAKey) key).getModulus().bitLength() < MINIMUM_RSA_BITS) {
            throw new InvalidKeyException("The RSA key must have at least " + MINIMUM_RSA_BITS + " bits");
        }
        if (key instanceof ECKey && ((ECKey) key).getParams().getOrder().bitLength() < MINIMUM_EC_BITS) {
            throw new InvalidKeyException("The EC key must have at least " + MINIMUM_EC_BITS + " bits");
        }
    }
}
