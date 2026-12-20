package io.github.avec112.security.crypto;

import io.github.avec112.security.encoding.EncodingUtil;
import java.util.List;
import java.util.stream.Collectors;

/** The only PEM block in a text. Text before and after it is ignored, since tools like OpenSSL can write it. */
final class PemBlock {

    private static final String BEGIN = "-----BEGIN ";
    private static final String END = "-----END ";
    private static final String DASHES = "-----";

    private final String label;
    private final byte[] content;

    private PemBlock(String label, byte[] content) {
        this.label = label;
        this.content = content;
    }

    /**
     * Reads the block.
     *
     * @throws IllegalArgumentException if the text does not have exactly one complete block with valid Base64. The message
     *     does not include the text
     */
    static PemBlock parse(String pem) {
        List<String> lines = pem.lines().map(String::strip).collect(Collectors.toList());
        int begin = onlyMarker(lines, BEGIN);
        int end = onlyMarker(lines, END);
        String label = labelOf(lines.get(begin), BEGIN);
        if (end < begin || !label.equals(labelOf(lines.get(end), END))) {
            throw new IllegalArgumentException("The BEGIN and END lines of the PEM block do not match");
        }
        return new PemBlock(label, EncodingUtil.base64Decode(String.join("", lines.subList(begin + 1, end))));
    }

    /**
     * Returns the content if the block has the given label.
     *
     * @throws IllegalArgumentException if the label is another one
     */
    byte[] content(String expectedLabel) {
        if (!label.equals(expectedLabel)) {
            throw new IllegalArgumentException("The PEM block is not labelled " + expectedLabel);
        }
        return content;
    }

    byte[] content() {
        return content;
    }

    private static int onlyMarker(List<String> lines, String marker) {
        int found = -1;
        for (int i = 0; i < lines.size(); i++) {
            if (lines.get(i).startsWith(marker) && lines.get(i).endsWith(DASHES)) {
                if (found >= 0) {
                    throw new IllegalArgumentException("The text has more than one PEM block");
                }
                found = i;
            }
        }
        if (found < 0) {
            throw new IllegalArgumentException("The text does not have a complete PEM block");
        }
        return found;
    }

    private static String labelOf(String line, String marker) {
        return line.substring(marker.length(), line.length() - DASHES.length());
    }
}
