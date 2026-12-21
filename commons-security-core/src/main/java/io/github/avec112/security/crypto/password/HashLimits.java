package io.github.avec112.security.crypto.password;

import java.util.Base64;

/**
 * Limits for what a stored hash can cost to match. The cost is a part of the hash, so a manipulated hash could otherwise
 * use all the memory, or keep the CPU busy for hours. The limits are far above the parameters that are recommended for
 * logins, and also accept the highest ones in common use: 2 GiB and one iteration (RFC 9106), and 1 GiB and four iterations
 * (libsodium).
 */
final class HashLimits {

    private static final long KIB = 1024;
    private static final long GIB = KIB * KIB * KIB;

    private static final long MAX_MEMORY = 2 * GIB;
    /** The memory times the number of times it is filled, which decides the time. Takes up to about 10 seconds. */
    private static final long MAX_WORK = 4 * GIB;

    private static final int MAX_ARGON2_PARALLELISM = 255;
    private static final int MIN_ARGON2_HASH_BYTES = 4;
    private static final int MIN_ARGON2_KIB_PER_LANE = 8;

    /** Each step doubles the time, and 17 takes about 6 seconds. */
    private static final int MAX_BCRYPT_COST = 17;

    private static final int MIN_BCRYPT_COST = 4;

    private HashLimits() {}

    /**
     * Checks a hash without the prefix, which must have the right format.
     *
     * @return true if the parameters are valid and within the limits
     * @throws IllegalArgumentException if a value is not valid
     * @throws IndexOutOfBoundsException if a part is missing
     */
    static boolean accept(PasswordEncoderType type, String hash) {
        return switch (type) {
            case ARGON2 -> acceptArgon2(new Argon2Hash(hash));
            case SCRYPT -> acceptScrypt(hash);
            case BCRYPT -> acceptBcrypt(hash);
            case PBKDF2 -> true; // the parameters are fixed, and not a part of the hash
        };
    }

    private static boolean acceptArgon2(Argon2Hash hash) {
        if (!hash.hasKnownVersion()
                || hash.hashBytes < MIN_ARGON2_HASH_BYTES
                || hash.memoryKib < 1
                || hash.iterations < 1
                || hash.parallelism < 1
                || hash.parallelism > MAX_ARGON2_PARALLELISM) {
            return false;
        }
        long memory = KIB * Math.max(hash.memoryKib, MIN_ARGON2_KIB_PER_LANE * hash.parallelism);
        return isWithinLimits(memory, hash.iterations);
    }

    /** The format is {@code $<parameters>$<salt>$<hash>}, where the parameters are log2(N), r and p in hex. */
    private static boolean acceptScrypt(String hash) {
        String[] parts = hash.split("\\$");
        Base64.getDecoder().decode(parts[2]);
        Base64.getDecoder().decode(parts[3]);

        long parameters = Long.parseLong(parts[1], 16);
        int logN = (int) (parameters >> 16 & 0xffff);
        int r = (int) (parameters >> 8 & 0xff);
        int p = (int) (parameters & 0xff);
        if (logN < 1 || logN > 30 || r < 1 || p < 1 || (r == 1 && logN >= 16)) {
            return false;
        }
        return isWithinLimits(128L * r << logN, p);
    }

    /** The format is {@code $2a$<cost>$<salt and hash>}, where the version can also be 2, 2b or 2y. */
    private static boolean acceptBcrypt(String hash) {
        int cost = Integer.parseInt(hash.split("\\$")[2]);
        return cost >= MIN_BCRYPT_COST && cost <= MAX_BCRYPT_COST;
    }

    /** The memory is checked first, so the multiplication cannot overflow. */
    private static boolean isWithinLimits(long memory, int times) {
        return memory <= MAX_MEMORY && memory * times <= MAX_WORK;
    }
}
