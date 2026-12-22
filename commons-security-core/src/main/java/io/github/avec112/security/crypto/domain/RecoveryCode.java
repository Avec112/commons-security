package io.github.avec112.security.crypto.domain;

import io.github.avec112.security.crypto.random.RandomUtil;
import java.util.regex.Pattern;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Value;

/**
 * A random code that a person can write on paper and type in later, such as {@code 7KQM-X4RT-9HWB-C2PN-V6DJ}. Use it as the
 * password for data or a key that must be possible to open when the usual way fails, for example a share of a secret. Keep the
 * encrypted data in the application, and only the code on paper.
 *
 * <p>The code has 20 characters, which is 100 random bits. Encryption with a password makes each guess slow, which adds about 19
 * bits. The letters I and O and the digits 0 and 1 are not used, since they are easy to mix up.</p>
 *
 * <p>Show the code once, and do not store it. The library cannot make the same code again.</p>
 */
@Value
@AllArgsConstructor(access = AccessLevel.PRIVATE)
public class RecoveryCode {

    private static final String ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"; // 32 characters, so each has 5 bits
    private static final String NOT_USED = "IO01";
    private static final int GROUP_LENGTH = 4;
    private static final int LENGTH = 5 * GROUP_LENGTH;

    /** Spaces, hyphens and the dashes of a word processor, and characters that cannot be seen. */
    private static final Pattern SEPARATORS = Pattern.compile("[\\s\\p{Zs}\\p{Pd}\\p{Cf}\\u2212]");

    /** The code in upper case with hyphens, as it is to be written on paper. It must be kept secret. */
    String value;

    /**
     * Makes a new code.
     *
     * @return the code
     */
    public static RecoveryCode generate() {
        StringBuilder characters = new StringBuilder();
        for (byte random : RandomUtil.randomBytes(LENGTH)) {
            characters.append(ALPHABET.charAt(random & ALPHABET.length() - 1));
        }
        return new RecoveryCode(grouped(characters));
    }

    /**
     * Reads a code that a person has typed. Upper and lower case are the same, and spaces and hyphens do not matter.
     *
     * <p>This only finds a wrong number of characters, and characters that are never used. Other errors are found when the data
     * is decrypted.</p>
     *
     * @param typed the typed text
     * @return the code
     * @throws IllegalArgumentException if the text cannot be a code. The message does not include the text
     */
    public static RecoveryCode parse(String typed) {
        StringBuilder characters = new StringBuilder();
        for (char typedCharacter : SEPARATORS.matcher(typed).replaceAll("").toCharArray()) {
            char character = Character.toUpperCase(typedCharacter);
            if (NOT_USED.indexOf(character) >= 0) {
                throw new IllegalArgumentException(
                        "The letters I and O and the digits 0 and 1 are never used in a recovery code");
            }
            if (ALPHABET.indexOf(character) < 0) {
                throw new IllegalArgumentException("A recovery code only has the letters A to Z and digits");
            }
            characters.append(character);
        }
        if (characters.length() != LENGTH) {
            throw new IllegalArgumentException(
                    "A recovery code has " + LENGTH + " characters, but this has " + characters.length());
        }
        return new RecoveryCode(grouped(characters));
    }

    /**
     * Returns the code as a password, for the methods that encrypt and decrypt with one. It is the same as
     * {@link #getValue()}, so the text on the paper also works as the password in other tools.
     *
     * @return the password
     */
    public Password toPassword() {
        return new Password(value);
    }

    /** Masks the value, so that it does not end up in logs. */
    @Override
    public String toString() {
        return "RecoveryCode(value=***)";
    }

    private static String grouped(StringBuilder characters) {
        for (int i = LENGTH - GROUP_LENGTH; i > 0; i -= GROUP_LENGTH) {
            characters.insert(i, '-');
        }
        return characters.toString();
    }
}
