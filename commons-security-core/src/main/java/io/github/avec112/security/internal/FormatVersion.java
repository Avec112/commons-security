package io.github.avec112.security.internal;

import io.github.avec112.security.crypto.error.BadCipherTextException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Error messages for data in a format that is not known. Data from a newer version of the library must not look damaged,
 * since the user can read it by upgrading.
 */
public final class FormatVersion {

    private static final Pattern TEXT_VERSION = Pattern.compile("v([1-9]\\d{0,2})\\..+", Pattern.DOTALL);

    // Damaged data and other files can start with any byte. Text files start with 9 (tab) or higher
    private static final int HIGHEST_LIKELY_BYTE = 8;

    private static final String UNKNOWN_CIPHER_TEXT = "Unknown cipher text format";

    private FormatVersion() {}

    /**
     * Returns the exception for encrypted text that does not have a known format.
     *
     * @param text the encrypted text
     * @param latest the latest version that is supported
     * @return the exception, which says so if the text has a newer version
     */
    public static BadCipherTextException unknownCipherText(String text, int latest) {
        return new BadCipherTextException(messageFor(text, latest, UNKNOWN_CIPHER_TEXT));
    }

    /**
     * Returns the exception for encrypted bytes that do not have a known format.
     *
     * @param data the encrypted data, or the start of it
     * @param latest the latest version that is supported
     * @return the exception, which says so if the data has a newer version
     */
    public static BadCipherTextException unknownCipherText(byte[] data, int latest) {
        boolean newer = data.length > 0 && data[0] > latest && data[0] <= HIGHEST_LIKELY_BYTE;
        return new BadCipherTextException(newer ? notSupported(String.valueOf(data[0])) : UNKNOWN_CIPHER_TEXT);
    }

    /**
     * Returns the message for text that does not have a known format.
     *
     * @param text the text, which is never included in the message
     * @param latest the latest version that is supported
     * @param unknown the message if the text does not have a newer version
     * @return the message
     */
    public static String messageFor(String text, int latest, String unknown) {
        Matcher matcher = TEXT_VERSION.matcher(text);
        return matcher.matches() && Integer.parseInt(matcher.group(1)) > latest
                ? notSupported(matcher.group(1))
                : unknown;
    }

    /**
     * Returns the message for a version that is not supported.
     *
     * @param version the version
     * @return the message
     */
    public static String notSupported(String version) {
        return "Version " + version + " is not supported by this version of the library";
    }
}
