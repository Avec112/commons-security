package io.github.avec112.security.crypto.password;

/**
 * The algorithms for encoding passwords. Use {@link #ARGON2} for new passwords.
 *
 * <ul>
 *   <li>{@link #ARGON2}: Argon2id with 19 MiB of memory, 2 iterations and 1 lane, the minimum that OWASP recommends</li>
 *   <li>{@link #BCRYPT}: cost 10. Only uses the first 72 bytes of the password in UTF-8. A longer one cannot be encoded, or
 *       upgraded from BCrypt to another type</li>
 *   <li>{@link #SCRYPT}: N=2^17, r=8 and p=1, one of the choices that OWASP recommends. Needs 128 MiB of memory</li>
 *   <li>{@link #PBKDF2}: HMAC-SHA256 with 310,000 iterations, which is less than the 600,000 that OWASP recommends. The
 *       number is not a part of the encoded password, so it cannot be raised. Only choose it if FIPS 140 requires it</li>
 * </ul>
 */
public enum PasswordEncoderType {
    // tag::algorithms[]
    ARGON2("argon2"), // default
    BCRYPT("bcrypt"),
    SCRYPT("scrypt"),
    PBKDF2("pbkdf2");
    // end::algorithms[]

    private final String id;

    PasswordEncoderType(String id) {
        this.id = id;
    }

    public String id() {
        return id;
    }
}
