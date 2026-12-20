package io.github.avec112.security.encoding;

import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;
import org.apache.commons.lang3.Validate;

/** Base64 and hex. */
public final class EncodingUtil {

    private static final HexFormat HEX = HexFormat.of();

    private EncodingUtil() {}

    /**
     * Encodes with the standard Base64 alphabet and padding (RFC 4648).
     *
     * @param src the bytes, can be empty
     * @return the Base64 text
     */
    public static String base64Encode(byte[] src) {
        Objects.requireNonNull(src, "Argument src cannot be null");
        return Base64.getEncoder().encodeToString(src);
    }

    /**
     * Decodes Base64 with the standard alphabet and padding (RFC 4648). ASCII whitespace is ignored, since the text can be
     * wrapped. Everything else that {@link #base64Encode(byte[])} would not have written is rejected.
     *
     * @param src the Base64 text
     * @return the decoded bytes
     * @throws IllegalArgumentException if the text is blank or not valid Base64
     */
    public static byte[] base64Decode(String src) {
        Validate.notBlank(src, "Argument src cannot be null or blank");
        String encoded = src.replaceAll("\\s", "");
        byte[] decoded = decodeOrNull(encoded);
        // The JDK also accepts missing padding and unused bits that are not zero
        if (decoded == null || !Base64.getEncoder().encodeToString(decoded).equals(encoded)) {
            throw new IllegalArgumentException("The text is not valid Base64"); // must not include the text
        }
        return decoded;
    }

    /** The exception from the JDK is dropped, since it includes a part of the text, which can be a secret. */
    private static byte[] decodeOrNull(String encoded) {
        try {
            return Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /**
     * Encodes as hex with lower case letters.
     *
     * @param src the bytes, can be empty
     * @return the hex text, with two characters for each byte
     */
    public static String hexEncode(byte[] src) {
        Objects.requireNonNull(src, "Argument src cannot be null");
        return HEX.formatHex(src);
    }

    /**
     * Decodes hex with upper or lower case letters, and without separators.
     *
     * @param src the hex text
     * @return the decoded bytes
     * @throws IllegalArgumentException if the text is blank, has an odd length or a character that is not hex
     */
    public static byte[] hexDecode(String src) {
        Validate.notBlank(src, "Argument src cannot be null or blank");
        try {
            return HEX.parseHex(src);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("The text is not valid hex"); // must not include the text
        }
    }
}
