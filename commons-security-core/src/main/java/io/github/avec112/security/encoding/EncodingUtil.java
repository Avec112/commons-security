package io.github.avec112.security.encoding;

import java.util.Base64;
import java.util.Objects;
import org.apache.commons.codec.DecoderException;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.lang3.Validate;

public class EncodingUtil {

    public static String base64Encode(byte[] src) {
        Objects.requireNonNull(src, "Argument src cannot be null");
        Validate.isTrue(src.length > 0);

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

    public static String hexEncode(byte[] src) {
        Objects.requireNonNull(src, "Argument src cannot be null");
        Validate.isTrue(src.length > 0);

        return Hex.encodeHexString(src);
    }

    public static byte[] hexDecode(String src) throws DecoderException {
        Validate.notBlank(src, "Argument src cannot be null or blank");
        return Hex.decodeHex(src);
    }
}
