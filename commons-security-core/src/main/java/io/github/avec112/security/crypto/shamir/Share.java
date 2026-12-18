package io.github.avec112.security.crypto.shamir;

import lombok.Value;

@Value
public class Share {
    String value;

    /** Masks the value, so that it does not end up in logs. */
    @Override
    public String toString() {
        return "Share(value=***)";
    }
}
