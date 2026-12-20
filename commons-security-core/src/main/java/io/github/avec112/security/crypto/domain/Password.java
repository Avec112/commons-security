package io.github.avec112.security.crypto.domain;

import lombok.NonNull;
import lombok.Value;

/** The value cannot be null, but can be empty. */
@Value
public class Password {
    @NonNull String value;

    /** Masks the value, so that it does not end up in logs. */
    @Override
    public String toString() {
        return "Password(value=***)";
    }
}
