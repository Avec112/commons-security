package io.github.avec112.security.crypto.error;

import java.security.GeneralSecurityException;

/** The cipher cannot be set up, for example because the key has the wrong type or is too weak. */
public class BadCipherConfigurationException extends GeneralSecurityException {
    public BadCipherConfigurationException(String message, Throwable e) {
        super(message, e);
    }

    public BadCipherConfigurationException(Throwable cause) {
        super(cause);
    }
}
