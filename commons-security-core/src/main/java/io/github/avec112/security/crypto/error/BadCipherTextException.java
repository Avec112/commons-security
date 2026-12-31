package io.github.avec112.security.crypto.error;

import java.security.GeneralSecurityException;

/**
 * The data cannot be decrypted, because it is corrupt, altered or in an unknown format, or the key or password is wrong.
 * The message says so if the data has a version that is not supported, for example from a newer version of the library.
 */
public class BadCipherTextException extends GeneralSecurityException {
    public BadCipherTextException(String message) {
        super(message);
    }

    public BadCipherTextException(String message, Throwable cause) {
        super(message, cause);
    }
}
