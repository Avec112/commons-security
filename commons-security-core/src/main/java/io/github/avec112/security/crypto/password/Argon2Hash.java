package io.github.avec112.security.crypto.password;

import java.util.Base64;

/** The parameters of a hash such as {@code $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>}, read like Spring Security does. */
final class Argon2Hash {

    private static final int VERSION_10 = 0x10;
    private static final int VERSION_13 = 0x13; // the current one, from RFC 9106

    final String variant;
    final int version;
    final int memoryKib;
    final int iterations;
    final int parallelism;
    final int saltBytes;
    final int hashBytes;

    /**
     * Reads the hash.
     *
     * @throws IllegalArgumentException if a value is not valid
     * @throws IndexOutOfBoundsException if a part is missing
     */
    Argon2Hash(String hash) {
        String[] parts = hash.split("\\$");
        int next = 1;
        variant = parts[next++];
        // Spring Security uses 1.3 when the version is missing
        version = parts[next].startsWith("v=") ? number(parts[next++], "v=") : VERSION_13;
        String[] cost = parts[next++].split(",");
        memoryKib = number(cost[0], "m=");
        iterations = number(cost[1], "t=");
        parallelism = number(cost[2], "p=");
        saltBytes = Base64.getDecoder().decode(parts[next++]).length;
        hashBytes = Base64.getDecoder().decode(parts[next]).length;
    }

    boolean hasKnownVersion() {
        return version == VERSION_10 || version == VERSION_13;
    }

    boolean isCurrentArgon2id() {
        return "argon2id".equals(variant) && version == VERSION_13;
    }

    private static int number(String parameter, String name) {
        if (!parameter.startsWith(name)) {
            throw new IllegalArgumentException("The parameter " + name + " is missing");
        }
        return Integer.parseInt(parameter.substring(name.length()));
    }
}
