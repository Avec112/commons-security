package io.github.avec112.security.encoding;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class EncodingUtilTest {

    @ParameterizedTest
    @CsvSource({"Hello!, SGVsbG8h", "æøåö, w6bDuMOlw7Y=", "1234!#&, MTIzNCEjJg=="})
    void base64Encode(String input, String expected) {
        byte[] src = input.getBytes(StandardCharsets.UTF_8);
        assertEquals(expected, EncodingUtil.base64Encode(src));
    }

    @Test
    void base64EncodeBadInput() {
        // null
        assertThrows(NullPointerException.class, () -> EncodingUtil.base64Encode(null));
        // empty
        assertEquals("", EncodingUtil.base64Encode(new byte[0]));
    }

    @ParameterizedTest
    @CsvSource({"Hello!, SGVsbG8h", "æøåö, w6bDuMOlw7Y=", "1234!#&, MTIzNCEjJg=="})
    void base64Decode(String expected, String input) {
        final String actual = new String(EncodingUtil.base64Decode(input), StandardCharsets.UTF_8);
        assertEquals(expected, actual);
    }

    /** Text can be wrapped, for example in an e-mail or a configuration file. */
    @ParameterizedTest
    @ValueSource(strings = {" MTIzNCEjJg==\n", "MTIz\nNCEj\nJg==", "MTIz\r\nNCEj\r\n\tJg=="})
    void base64DecodeAcceptsWhitespace(String input) {
        assertThat(EncodingUtil.base64Decode(input)).asString().isEqualTo("1234!#&");
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "MTIz!NCEjJg==", // outside the alphabet
                "\uFEFFMTIzNCEjJg==", // byte order mark
                "MTIz\u00A0NCEjJg==", // not ASCII whitespace
                "-_-_", // the URL-safe alphabet
                "MTIzNCEjJg", // no padding
                "MTIzNCEjJg=", // too little padding
                "MTIzNCEjJg===", // too much padding
                "MTIzNCEjJg==MTIz", // data after the padding
                "MTIzNCEjJh==", // the unused bits are not zero
                "MTIzN", // a single character cannot be a byte
                "!!!!"
            })
    void base64DecodeRejectsOtherText(String input) {
        assertThatThrownBy(() -> EncodingUtil.base64Decode(input))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The text is not valid Base64") // must not include the text, which can be a secret
                .hasNoCause();
    }

    @ParameterizedTest
    @CsvSource({"Hello!, 48656c6c6f21", "æøåö, c3a6c3b8c3a5c3b6", "1234!#&, 31323334212326"})
    void hexEncode(String input, String expected) {
        byte[] src = input.getBytes(StandardCharsets.UTF_8);
        assertEquals(expected, EncodingUtil.hexEncode(src));
    }

    @Test
    void hexEncodeBadInput() {
        // null
        assertThrows(NullPointerException.class, () -> EncodingUtil.hexEncode(null));
        // empty
        assertEquals("", EncodingUtil.hexEncode(new byte[0]));
    }

    @ParameterizedTest
    @CsvSource({"Hello!, 48656c6c6f21", "æøåö, c3a6c3b8c3a5c3b6", "1234!#&, 31323334212326"})
    void hexDecode(String expected, String input) {
        final String actual = new String(EncodingUtil.hexDecode(input), StandardCharsets.UTF_8);
        assertEquals(expected, actual);
    }

    @Test
    void hexDecodeAcceptsUpperCase() {
        assertThat(EncodingUtil.hexDecode("48656C6C6F21")).asString().isEqualTo("Hello!");
    }

    @ParameterizedTest
    @ValueSource(strings = {"4", "zz", "48 65", "0x48", "4865g6"})
    void hexDecodeRejectsOtherText(String input) {
        assertThatThrownBy(() -> EncodingUtil.hexDecode(input))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The text is not valid hex") // must not include the text, which can be a secret
                .hasNoCause();
    }
}
