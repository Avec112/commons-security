package io.github.avec112.security.crypto.error;

import java.security.GeneralSecurityException;

/** The data cannot be decrypted, because it is corrupt, altered or in an unknown format, or the key or password is wrong. */
public class BadCipherTextException extends GeneralSecurityException {
    public BadCipherTextException(String message) {
        super(message);
    }

    public BadCipherTextException(String message, Throwable cause) {
        super(message, cause);
    }
}
