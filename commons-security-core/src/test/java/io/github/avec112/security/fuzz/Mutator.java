package io.github.avec112.security.fuzz;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

/** Makes random changes to valid data. The same seed gives the same changes. */
final class Mutator {

    private static final int MAX_CHANGES = 4;
    private static final int MAX_INSERTED = 8;
    private static final byte[] INTERESTING_BYTES = {0, 1, 2, 0x30, 0x7f, (byte) 0x80, (byte) 0x84, (byte) 0xff};
    private static final List<String> INTERESTING_TEXT = List.of(
            ".",
            "=",
            "==",
            "-",
            "_",
            "+",
            "/",
            "!",
            " ",
            "\n",
            "\r\n",
            "\t",
            "\0",
            "\"",
            "{",
            "}",
            "[",
            "]",
            ":",
            ",",
            "null",
            "0",
            "v1.",
            "v2.",
            "key.",
            "keyid.",
            "AAAA",
            "æ",
            "\u00a0",
            "\ufeff",
            "\ud83d\ude00",
            "-----",
            "-----BEGIN PUBLIC KEY-----\n",
            "-----END PUBLIC KEY-----\n");

    private final Random random;

    Mutator(long seed) {
        random = new Random(seed);
    }

    byte[] change(byte[] valid) {
        byte[] data = valid;
        for (int i = random.nextInt(MAX_CHANGES); i >= 0; i--) {
            data = changeOnce(data);
        }
        return data;
    }

    String change(String valid) {
        String text = valid;
        for (int i = random.nextInt(MAX_CHANGES); i >= 0; i--) {
            text = changeOnce(text);
        }
        return text;
    }

    private byte[] changeOnce(byte[] data) {
        int from = random.nextInt(data.length + 1);
        int to = from + random.nextInt(data.length - from + 1);
        int next = Math.min(from + 1, data.length);
        byte[] start = Arrays.copyOf(data, from);
        return switch (random.nextInt(6)) {
            case 0 -> concat(start, flipBit(Arrays.copyOfRange(data, from, next)), end(data, next));
            case 1 -> concat(start, interestingByte(), end(data, next));
            case 2 -> concat(start, new byte[0], end(data, to)); // removes a part
            case 3 -> start; // removes the end
            case 4 -> concat(Arrays.copyOf(data, to), new byte[0], end(data, from)); // repeats a part
            default -> concat(start, randomBytes(), end(data, from));
        };
    }

    private static byte[] end(byte[] data, int from) {
        return Arrays.copyOfRange(data, from, data.length);
    }

    private byte[] flipBit(byte[] part) {
        if (part.length > 0) {
            part[0] ^= (byte) (1 << random.nextInt(Byte.SIZE));
        }
        return part;
    }

    private byte[] interestingByte() {
        return new byte[] {INTERESTING_BYTES[random.nextInt(INTERESTING_BYTES.length)]};
    }

    private byte[] randomBytes() {
        byte[] bytes = new byte[1 + random.nextInt(MAX_INSERTED)];
        random.nextBytes(bytes);
        return bytes;
    }

    private static byte[] concat(byte[] start, byte[] middle, byte[] end) {
        byte[] result = Arrays.copyOf(start, start.length + middle.length + end.length);
        System.arraycopy(middle, 0, result, start.length, middle.length);
        System.arraycopy(end, 0, result, start.length + middle.length, end.length);
        return result;
    }

    private String changeOnce(String text) {
        int from = random.nextInt(text.length() + 1);
        int to = from + random.nextInt(text.length() - from + 1);
        String start = text.substring(0, from);
        String interesting = INTERESTING_TEXT.get(random.nextInt(INTERESTING_TEXT.size()));
        return switch (random.nextInt(6)) {
            case 0 -> start + interesting + text.substring(from);
            case 1 -> start + interesting + text.substring(Math.min(from + 1, text.length()));
            case 2 -> start + text.substring(to); // removes a part
            case 3 -> start; // removes the end
            case 4 -> text.substring(0, to) + text.substring(from); // repeats a part
            default -> new String(changeOnce(text.getBytes(StandardCharsets.UTF_8)), StandardCharsets.UTF_8);
        };
    }
}
