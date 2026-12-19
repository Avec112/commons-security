package io.github.avec112.security.crypto.error;

public class MissingPlainTextException extends NullPointerException {

    public MissingPlainTextException() {
        this("plainText cannot be null");
    }

    public MissingPlainTextException(String message) {
        super(message);
    }
}
