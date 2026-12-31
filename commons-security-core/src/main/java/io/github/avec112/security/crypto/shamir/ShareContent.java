package io.github.avec112.security.crypto.shamir;

import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.FormatVersion;
import java.nio.ByteBuffer;
import java.util.Arrays;

/**
 * The content of a share: {@code v1.} and the Base64 encoded threshold, index, id of the split and part of the secret.
 */
final class ShareContent {

    private static final int VERSION = 1;
    static final String HEADER = "v" + VERSION + ".";
    static final int SPLIT_ID_LENGTH = 16;

    private static final int PREFIX_LENGTH = 2 + SPLIT_ID_LENGTH; // threshold and index are one byte each

    final int threshold;
    final int index;
    final byte[] splitId;
    final byte[] part;

    ShareContent(int threshold, int index, byte[] splitId, byte[] part) {
        this.threshold = threshold;
        this.index = index;
        this.splitId = splitId;
        this.part = part;
    }

    static ShareContent decode(Share share) {
        String value = share.getValue().strip();
        if (!value.startsWith(HEADER)) {
            // The message must not include the share
            throw new IllegalArgumentException(FormatVersion.messageFor(value, VERSION, "Invalid share format"));
        }
        String encoded = value.substring(HEADER.length());
        byte[] data = encoded.isEmpty() ? new byte[0] : EncodingUtil.base64Decode(encoded);
        if (data.length <= PREFIX_LENGTH) {
            throw new IllegalArgumentException("Invalid share format. The share is too short");
        }
        return new ShareContent(
                data[0] & 0xff,
                data[1] & 0xff,
                Arrays.copyOfRange(data, 2, PREFIX_LENGTH),
                Arrays.copyOfRange(data, PREFIX_LENGTH, data.length));
    }

    Share encode() {
        byte[] data = ByteBuffer.allocate(PREFIX_LENGTH + part.length)
                .put((byte) threshold)
                .put((byte) index)
                .put(splitId)
                .put(part)
                .array();
        return new Share(HEADER + EncodingUtil.base64Encode(data));
    }

    boolean isFromSameSplitAs(ShareContent other) {
        return threshold == other.threshold
                && Arrays.equals(splitId, other.splitId)
                && part.length == other.part.length;
    }
}
