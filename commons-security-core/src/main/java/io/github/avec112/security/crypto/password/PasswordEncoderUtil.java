package io.github.avec112.security.crypto.password;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.PasswordTooLongException;
import io.github.avec112.security.internal.Utf8;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.lang3.Validate;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder;

/**
 * Utility class for handling password encoding and matching using various encoding schemes.
 * Supports common encoding types such as Argon2, BCrypt, SCrypt, and PBKDF2.
 * This class provides methods for encoding plaintext passwords and verifying encoded passwords.
 *
 * The encoded password must start with a prefix in lower case that tells the encoding type.
 * For example, "{argon2}$argon2id$v=..." indicates the use of Argon2 encoding.
 *
 * BCrypt only uses the first 72 bytes of the password in UTF-8. A longer password matches a BCrypt hash of its first 72
 * bytes, since hashes from other systems can depend on that. It cannot be encoded with BCrypt, or upgraded from it, which
 * gives {@link PasswordTooLongException}.
 *
 * The cost of a match is a part of the encoded password, except for PBKDF2. An encoded password counts as damaged if it
 * needs more than 2 GiB of memory, or if the memory multiplied by the Argon2 iterations or the SCrypt parallelization is more
 * than 4 GiB. The Argon2 parallelism can be at most 255, and the BCrypt cost at most 17. Within the limits, a match can
 * still take several seconds and need more memory than the application has.
 *
 * This class relies on the DelegatingPasswordEncoder to delegate encoding and matching
 * operations to the appropriate password encoder based on the specified or implied encoding type.
 */
public class PasswordEncoderUtil {

    private static final Pattern PREFIX_PATTERN = Pattern.compile("^\\{([a-zA-Z0-9_-]+)}");
    // The salt and the hash of Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8(), in hex
    private static final Pattern PBKDF2_PATTERN = Pattern.compile("[0-9a-fA-F]{96}");
    // Minimum recommended by OWASP. The parameters are part of the encoded password, so they can be changed
    private static final int ARGON2_SALT_BYTES = 16;
    private static final int ARGON2_HASH_BYTES = 32;
    private static final int ARGON2_PARALLELISM = 1;
    private static final int ARGON2_MEMORY_KIB = 19 * 1024;
    private static final int ARGON2_ITERATIONS = 2;

    // One of the choices that OWASP recommends. It was N=2^16 up to 0.11.0
    private static final int SCRYPT_CPU_COST = 1 << 17; // N
    private static final int SCRYPT_MEMORY_COST = 8; // r
    private static final int SCRYPT_PARALLELIZATION = 1; // p
    private static final int SCRYPT_HASH_BYTES = 32;
    private static final int SCRYPT_SALT_BYTES = 16;

    private static final int BCRYPT_MAX_PASSWORD_BYTES = 72;

    private static final Map<String, PasswordEncoder> ENCODERS;
    private static final Map<PasswordEncoderType, PasswordEncoder> DELEGATING_ENCODERS;
    private static final PasswordEncoderType DEFAULT_ENCODER = PasswordEncoderType.ARGON2;

    static {
        Map<String, PasswordEncoder> map = new HashMap<>();
        map.put(
                PasswordEncoderType.ARGON2.id(),
                new Argon2PasswordEncoder(
                        ARGON2_SALT_BYTES,
                        ARGON2_HASH_BYTES,
                        ARGON2_PARALLELISM,
                        ARGON2_MEMORY_KIB,
                        ARGON2_ITERATIONS));
        map.put(
                PasswordEncoderType.SCRYPT.id(),
                new SCryptPasswordEncoder(
                        SCRYPT_CPU_COST,
                        SCRYPT_MEMORY_COST,
                        SCRYPT_PARALLELIZATION,
                        SCRYPT_HASH_BYTES,
                        SCRYPT_SALT_BYTES));
        map.put(PasswordEncoderType.BCRYPT.id(), new BCryptPasswordEncoder());
        map.put(PasswordEncoderType.PBKDF2.id(), Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8());
        ENCODERS = Collections.unmodifiableMap(map);

        // Pre-build cached delegating encoders for each type
        Map<PasswordEncoderType, PasswordEncoder> delegatingMap = new HashMap<>();
        for (PasswordEncoderType type : PasswordEncoderType.values()) {
            delegatingMap.put(type, new DelegatingPasswordEncoder(type.id(), ENCODERS));
        }
        DELEGATING_ENCODERS = Collections.unmodifiableMap(delegatingMap);
    }

    /**
     * Private constructor to prevent instantiation of the {@code PasswordEncoderUtil} utility class.
     *
     * This class is designed to provide static utility methods related to password encoding
     * and matching, and should not be instantiated.
     */
    private PasswordEncoderUtil() {}

    /**
     * Returns a cached delegating password encoder for the specified type.
     *
     * @param type the password encoder type to delegate to; must not be null
     * @return a {@link PasswordEncoder} instance configured to delegate to the specified type
     */
    private static PasswordEncoder delegating(PasswordEncoderType type) {
        return DELEGATING_ENCODERS.get(type);
    }

    /**
     * Will encode with ARGON2 encoder
     * @param password plaintext password to encode
     * @return encoded password
     */
    public static String encode(Password password) {
        return encode(password, DEFAULT_ENCODER);
    }

    /**
     * Encodes the provided plaintext password using the specified password encoder type.
     *
     * @param password the plaintext password to encode; must not be blank
     * @param encoderType the type of password encoder to use for encoding; must not be null
     * @return the encoded password as a string
     * @throws PasswordTooLongException if the type is BCRYPT, and the password has more than 72 bytes in UTF-8
     */
    public static String encode(Password password, PasswordEncoderType encoderType) {
        requirePassword(password);
        Objects.requireNonNull(encoderType);
        if (encoderType == PasswordEncoderType.BCRYPT) {
            requireWithinBcryptLimit(password);
        }

        PasswordEncoder passwordEncoder = delegating(encoderType);
        return passwordEncoder.encode(password.getValue());
    }

    /**
     * Automatically detects the encoder type from the encoded password's prefix
     * and verifies if the plaintext password matches.
     * This method parses the {id} prefix from the encoded password to determine
     * which encoder to use for matching.
     *
     * @param password plaintext password to verify; a blank password never matches
     * @param encodedPassword encoded password with {id} prefix; must not be blank
     * @return true if password match, and false if not, also if the encoded password is damaged or costs too
     *     much to match
     * @throws IllegalArgumentException if the encoded password doesn't have a valid prefix
     */
    public static boolean matches(Password password, String encodedPassword) {
        Objects.requireNonNull(password, "password cannot be null");

        PasswordEncoderType type = getPasswordEncoderType(encodedPassword);
        return StringUtils.isNotBlank(password.getValue())
                && isWellFormed(type, encodedPassword)
                && delegating(type).matches(password.getValue(), encodedPassword);
    }

    /**
     * Extracts the password encoder type (e.g. "argon2", "bcrypt", "scrypt", "pbkdf2")
     * from an encoded password string.
     *
     * @param encodedPassword the encoded password string, must start with {id}
     * @return the PasswordEncoderType if recognized
     * @throws IllegalArgumentException if no valid prefix is found or unsupported type
     */
    public static PasswordEncoderType getPasswordEncoderType(String encodedPassword) {
        Validate.notBlank(encodedPassword, "Encoded password cannot be null or blank");

        Matcher matcher = PREFIX_PATTERN.matcher(encodedPassword);
        if (matcher.find()) {
            String id = matcher.group(1);
            for (PasswordEncoderType type : PasswordEncoderType.values()) {
                if (type.id().equals(id)) { // the encoders only accept lower case
                    return type;
                }
            }
            throw new IllegalArgumentException("Unsupported password encoder type: " + id);
        }

        throw new IllegalArgumentException("Encoded password does not contain a valid prefix");
    }

    /**
     * Checks if an encoded password should be encoded again with the target type.
     * Returns true if the current encoding type is any other than the target type, also a stronger one, or if it is the
     * same type with weaker parameters than the ones used by {@link #encode(Password, PasswordEncoderType)}.
     *
     * <ul>
     *   <li>Argon2: another variant than Argon2id, an older version than 1.3, or a lower value for the memory, the
     *       iterations, or the length of the salt or the hash. Each value is compared by itself, so more memory does not
     *       make up for fewer iterations. The parallelism is not compared.</li>
     *   <li>SCrypt: a lower value for the CPU cost, memory cost or parallelization</li>
     *   <li>BCrypt: a lower cost</li>
     *   <li>PBKDF2: always false, since the parameters are not part of the encoded password</li>
     * </ul>
     *
     * @param encodedPassword the currently encoded password
     * @param targetType the desired password encoder type (typically ARGON2)
     * @return true if the password should be re-encoded with the target type
     * @throws IllegalArgumentException if the encoded password doesn't have a valid prefix or is damaged, since it cannot
     *     be matched or upgraded. The message does not include it
     */
    public static boolean needsUpgrade(String encodedPassword, PasswordEncoderType targetType) {
        Objects.requireNonNull(targetType);

        PasswordEncoderType currentType = requireWellFormed(encodedPassword);
        if (currentType != targetType) {
            return true;
        }
        return targetType == PasswordEncoderType.ARGON2
                ? isWeakerArgon2(new Argon2Hash(withoutPrefix(currentType, encodedPassword)))
                : delegating(targetType).upgradeEncoding(encodedPassword);
    }

    /** The encoder only compares the memory and iterations. */
    private static boolean isWeakerArgon2(Argon2Hash hash) {
        return !hash.isCurrentArgon2id()
                || hash.memoryKib < ARGON2_MEMORY_KIB
                || hash.iterations < ARGON2_ITERATIONS
                || hash.saltBytes < ARGON2_SALT_BYTES
                || hash.hashBytes < ARGON2_HASH_BYTES;
    }

    private static String withoutPrefix(PasswordEncoderType type, String encodedPassword) {
        return encodedPassword.substring(type.id().length() + 2);
    }

    /**
     * Checks if an encoded password needs to be upgraded to the default algorithm (ARGON2) with the current parameters.
     *
     * @param encodedPassword the currently encoded password
     * @return true if the password should be re-encoded with ARGON2
     * @throws IllegalArgumentException if the encoded password doesn't have a valid prefix or is damaged
     */
    public static boolean needsUpgrade(String encodedPassword) {
        return needsUpgrade(encodedPassword, DEFAULT_ENCODER);
    }

    /**
     * Upgrades an encoded password from one encoder type to another.
     * This method verifies the raw password against the old encoded password,
     * and if valid, re-encodes it with the target encoder type.
     *
     * <p>A BCrypt hash can only confirm the first 72 bytes of the password in UTF-8. A longer password is rejected, since a
     * typing error after that would become a part of the new password. Keep the old hash, and let the user choose a new
     * password.</p>
     *
     * @param rawPassword the plaintext password to verify and re-encode
     * @param oldEncodedPassword the currently encoded password
     * @param targetType the desired password encoder type for the upgrade
     * @return the newly encoded password with the target encoder type
     * @throws PasswordTooLongException if the password matches, but the old or the new type is BCRYPT, and the password has
     *     more than 72 bytes in UTF-8
     * @throws IllegalArgumentException if the raw password does not match the old encoded password, or the old encoded
     *     password is damaged
     */
    public static String upgradePassword(
            Password rawPassword, String oldEncodedPassword, PasswordEncoderType targetType) {
        requirePassword(rawPassword);
        Objects.requireNonNull(targetType);
        requireWellFormed(oldEncodedPassword);

        // Verify the raw password matches the old encoded password
        if (!matches(rawPassword, oldEncodedPassword)) {
            throw new IllegalArgumentException("Raw password does not match the encoded password");
        }
        if (getPasswordEncoderType(oldEncodedPassword) == PasswordEncoderType.BCRYPT) {
            requireWithinBcryptLimit(rawPassword);
        }

        // Re-encode with the target encoder type
        return encode(rawPassword, targetType);
    }

    /**
     * Upgrades an encoded password to the default encoder type (ARGON2).
     * This method verifies the raw password against the old encoded password,
     * and if valid, re-encodes it with ARGON2.
     *
     * <p>A BCrypt hash can only confirm the first 72 bytes of the password in UTF-8. A longer password is rejected, since a
     * typing error after that would become a part of the new password. Keep the old hash, and let the user choose a new
     * password.</p>
     *
     * @param rawPassword the plaintext password to verify and re-encode
     * @param oldEncodedPassword the currently encoded password
     * @return the newly encoded password with ARGON2
     * @throws PasswordTooLongException if the password matches, but the old type is BCRYPT, and the password has more than 72
     *     bytes in UTF-8
     * @throws IllegalArgumentException if the raw password does not match the old encoded password, or the old encoded
     *     password is damaged
     */
    public static String upgradePassword(Password rawPassword, String oldEncodedPassword) {
        return upgradePassword(rawPassword, oldEncodedPassword, DEFAULT_ENCODER);
    }

    /** The encoders throw exceptions that include the encoded password, or log a warning, for a damaged one. */
    private static PasswordEncoderType requireWellFormed(String encodedPassword) {
        PasswordEncoderType type = getPasswordEncoderType(encodedPassword);
        if (!isWellFormed(type, encodedPassword)) {
            throw new IllegalArgumentException("The encoded password is damaged, or is not " + type.id());
        }
        return type;
    }

    private static boolean isWellFormed(PasswordEncoderType type, String encodedPassword) {
        String hash = withoutPrefix(type, encodedPassword);
        if (type == PasswordEncoderType.PBKDF2) {
            return PBKDF2_PATTERN.matcher(hash).matches();
        }
        try {
            ENCODERS.get(type.id()).upgradeEncoding(hash); // reads the parameters, which are part of the hash
            return HashLimits.accept(type, hash);
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            return false;
        }
    }

    private static void requirePassword(Password password) {
        Objects.requireNonNull(password, "password cannot be null");
        Validate.notBlank(password.getValue(), "password cannot be blank");
        Utf8.requireValid(password.getValue());
    }

    private static void requireWithinBcryptLimit(Password password) {
        byte[] bytes = Utf8.encode(password.getValue());
        Arrays.fill(bytes, (byte) 0);
        if (bytes.length > BCRYPT_MAX_PASSWORD_BYTES) {
            throw new PasswordTooLongException("BCrypt only uses the first " + BCRYPT_MAX_PASSWORD_BYTES
                    + " bytes of a password, and this is longer");
        }
    }
}
