package io.github.avec112.security.crypto.domain;

import lombok.Value;

@Value
public class Password {
    String value;

    /** Masks the value, so that it does not end up in logs. */
    @Override
    public String toString() {
        return "Password(value=***)";
    }
}
