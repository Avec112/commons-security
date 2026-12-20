package io.github.avec112.security.crypto.shamir;

import lombok.NonNull;
import lombok.Value;

/** The value cannot be null, but can be empty. */
@Value
public class Secret {
    @NonNull String value;

    /** Masks the value, so that it does not end up in logs. */
    @Override
    public String toString() {
        return "Secret(value=***)";
    }
}
