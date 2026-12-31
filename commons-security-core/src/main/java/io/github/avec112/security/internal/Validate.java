package io.github.avec112.security.internal;

import io.github.avec112.security.crypto.error.BadCipherTextException;
import java.security.InvalidKeyException;
import java.security.Key;
import java.security.interfaces.RSAKey;
import java.util.Locale;
import java.util.Objects;
import java.util.function.Supplier;
import javax.crypto.SecretKey;
import org.apache.commons.lang3.StringUtils;

public class Validate {

    private static final int MINIMUM_RSA_BITS = 2048;

    private Validate() {}

    public static void nonBlank(String argument, Supplier<? extends IllegalArgumentException> exceptionSupplier) {
        Objects.requireNonNull(exceptionSupplier, "Argument exceptionSupplier cannot be null");
        if (StringUtils.isBlank(argument)) {
            throw exceptionSupplier.get();
        }
    }

    public static void nonNull(Object argument, String argumentName) {
        org.apache.commons.lang3.Validate.notBlank(argumentName, "Argument argumentName cannot be null or blank");
        if (argument == null) {
            throw new NullPointerException("Argument " + argumentName + " cannot be null");
        }
    }

    /**
     * Encrypted data comes from outside the application, so an empty value is damaged data and not a programming error.
     *
     * @param cipherText the encrypted text
     * @throws BadCipherTextException if it is null or blank
     */
    public static void notBlankCipherText(String cipherText) throws BadCipherTextException {
        if (StringUtils.isBlank(cipherText)) {
            throw new BadCipherTextException("The encrypted text is empty");
        }
    }

    /**
     * Rejects RSA keys that are too weak to protect new data. Other keys are accepted.
     *
     * @param key the public or private key
     * @throws InvalidKeyException if the key is too weak
     */
    public static void strongKey(Key key) throws InvalidKeyException {
        if (key instanceof RSAKey && ((RSAKey) key).getModulus().bitLength() < MINIMUM_RSA_BITS) {
            throw new InvalidKeyException("The RSA key must have at least " + MINIMUM_RSA_BITS + " bits");
        }
    }

    /**
     * Rejects keys that name another HMAC algorithm than HMAC-SHA256, the only one the library uses. Names that are not
     * HMAC algorithms, such as RAW, do not say anything about it, and are accepted.
     *
     * @param key the secret key
     * @throws InvalidKeyException if the key is for another HMAC algorithm
     */
    public static void notForOtherHmac(SecretKey key) throws InvalidKeyException {
        String algorithm = key.getAlgorithm();
        if (algorithm == null) {
            return;
        }
        String name = algorithm
                .toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9]", ""); // HMAC-SHA256 is also written HmacSHA256
        if (name.startsWith("hmac") && !name.equals("hmac") && !name.equals("hmacsha256")) {
            throw new InvalidKeyException("The library uses HMAC-SHA256, but the key is for " + algorithm
                    + ". To use its value with HMAC-SHA256, make the key with"
                    + " new SecretKeySpec(key.getEncoded(), \"HmacSHA256\")");
        }
    }
}
