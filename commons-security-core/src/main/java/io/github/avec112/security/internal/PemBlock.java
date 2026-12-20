package io.github.avec112.security.internal;

import io.github.avec112.security.encoding.EncodingUtil;
import java.util.List;
import java.util.stream.Collectors;

/** The only PEM block in a text. Text before and after it is ignored, since tools like OpenSSL can write it. */
public final class PemBlock {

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
    public static PemBlock parse(String pem) {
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
    public byte[] content(String expectedLabel) {
        if (!label.equals(expectedLabel)) {
            throw new IllegalArgumentException("The PEM block is not labelled " + expectedLabel);
        }
        return content;
    }

    /**
     * Returns the content, whatever the label is.
     *
     * @return the content
     */
    public byte[] content() {
        return content;
    }

    /**
     * Writes a PEM block with lines of 64 characters.
     *
     * @param content the DER-encoded content
     * @param label the label, such as "PUBLIC KEY"
     * @return the PEM text
     */
    public static String format(byte[] content, String label) {
        String base64 = EncodingUtil.base64Encode(content);
        StringBuilder pem = new StringBuilder();
        pem.append(BEGIN).append(label).append(DASHES).append("\n");
        for (int i = 0; i < base64.length(); i += 64) {
            pem.append(base64, i, Math.min(i + 64, base64.length())).append("\n");
        }
        pem.append(END).append(label).append(DASHES).append("\n");
        return pem.toString();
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
