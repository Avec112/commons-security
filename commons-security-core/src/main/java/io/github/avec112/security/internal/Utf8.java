package io.github.avec112.security.internal;

import io.github.avec112.security.crypto.error.BadCipherTextException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Converts between text and UTF-8 without replacing anything. {@code String.getBytes()} and {@code new String()} replace
 * what cannot be converted, so that two different texts get the same bytes, or bytes that are not text are changed.
 */
public final class Utf8 {

    private Utf8() {}

    /**
     * @param text the text
     * @return the UTF-8 bytes
     * @throws IllegalArgumentException if the text is not valid Unicode, such as one half of a surrogate pair
     */
    public static byte[] encode(String text) {
        try {
            ByteBuffer buffer = StandardCharsets.UTF_8
                    .newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(text));
            byte[] bytes = Arrays.copyOf(buffer.array(), buffer.limit());
            Arrays.fill(buffer.array(), (byte) 0); // can hold a secret
            return bytes;
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("The text is not valid Unicode"); // must not include the text
        }
    }

    /**
     * Rejects a password that cannot be converted to UTF-8 without changing it. Some algorithms throw an
     * {@code IllegalStateException} for it, and others treat it as a different password.
     *
     * @param password the password
     * @throws IllegalArgumentException if it is not valid Unicode
     */
    public static void requireValid(String password) {
        Arrays.fill(encode(password), (byte) 0);
    }

    /**
     * @param data the UTF-8 bytes
     * @return the text
     * @throws CharacterCodingException if the bytes are not valid UTF-8
     */
    public static String decode(byte[] data) throws CharacterCodingException {
        return StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(data))
                .toString();
    }

    /**
     * @param decrypted the decrypted bytes
     * @return the text
     * @throws BadCipherTextException if the bytes are not valid UTF-8, such as when bytes were encrypted
     */
    public static String decrypted(byte[] decrypted) throws BadCipherTextException {
        try {
            return decode(decrypted);
        } catch (CharacterCodingException e) {
            throw new BadCipherTextException("The decrypted data is not text. Use the method that decrypts to bytes");
        }
    }
}
