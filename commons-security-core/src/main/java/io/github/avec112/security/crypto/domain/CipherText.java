package io.github.avec112.security.crypto.domain;

import lombok.NonNull;
import lombok.Value;

/** The value cannot be null, but can be empty. */
@Value
public class CipherText {
    @NonNull String value;
}
