package io.github.avec112.security.crypto.error;

/**
 * The password is longer than BCrypt can use, which is 72 bytes in UTF-8. BCrypt can neither encode it, nor confirm that all
 * of it is right.
 */
public class PasswordTooLongException extends IllegalArgumentException {

    public PasswordTooLongException(String message) {
        super(message);
    }
}
