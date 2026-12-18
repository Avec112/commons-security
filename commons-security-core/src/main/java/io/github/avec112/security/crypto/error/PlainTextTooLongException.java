package io.github.avec112.security.crypto.error;

/** The text is longer than RSA can encrypt with the given key. */
public class PlainTextTooLongException extends IllegalArgumentException {

    public PlainTextTooLongException(String message) {
        super(message);
    }
}
