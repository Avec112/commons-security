package io.github.avec112.security.crypto.mac;

import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import io.github.avec112.security.internal.Utf8;
import io.github.avec112.security.internal.Validate;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.SignatureException;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.SecretKey;

/**
 * HMAC-SHA256, which shows that data has not been altered by anyone without the key. Unlike with a digital signature, the
 * one that verifies has the same key, and could have made the HMAC as well.
 *
 * <p>A key that names another HMAC algorithm, such as {@code HmacSHA512}, gives {@link InvalidKeyException}, also when
 * verifying.</p>
 *
 * <pre>{@code
 * SecretKey key = KeyGeneratorUtil.generateHmacKey();
 * byte[] hmac = HmacUtil.hmac("data", key);
 * HmacUtil.requireValid(hmac, "data", key); // throws SignatureException if the data or the HMAC has been altered
 * }</pre>
 */
public final class HmacUtil extends BouncyCastleProviderInitializer {

    private static final String ALGORITHM = "HmacSHA256";
    private static final int MINIMUM_KEY_BYTES = 16;

    private HmacUtil() {}

    /**
     * Creates an HMAC of the text.
     *
     * @param data the text, can be empty
     * @param key  the secret key
     * @return the HMAC (32 bytes)
     * @throws GeneralSecurityException if the key cannot be used, for example because it has less than 128 bits
     */
    public static byte[] hmac(String data, SecretKey key) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        return hmac(Utf8.encode(data), key);
    }

    /**
     * Creates an HMAC of the data.
     *
     * @param data the data, can be empty
     * @param key  the secret key
     * @return the HMAC (32 bytes)
     * @throws GeneralSecurityException if the key cannot be used, for example because it has less than 128 bits or is an
     *     AES key
     */
    public static byte[] hmac(byte[] data, SecretKey key) throws GeneralSecurityException {
        Objects.requireNonNull(key, "key cannot be null");
        if ("AES".equalsIgnoreCase(key.getAlgorithm())) {
            throw new InvalidKeyException("The key is an AES key. Use an HMAC key, such as from generateHmacKey()");
        }
        return compute(data, key);
    }

    /** Also accepts AES keys, since 0.10.0 did, and HMACs made with them must still be verified. */
    private static byte[] compute(byte[] data, SecretKey key) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(key, "key cannot be null");
        Validate.notForOtherHmac(key);

        byte[] encoded = key.getEncoded(); // null when the key is stored in hardware
        if (encoded != null && encoded.length < MINIMUM_KEY_BYTES) {
            throw new InvalidKeyException("The key must have at least " + MINIMUM_KEY_BYTES * Byte.SIZE + " bits");
        }
        Mac mac = Mac.getInstance(ALGORITHM); // Java chooses a provider that supports the key
        mac.init(key);
        return mac.doFinal(data);
    }

    /**
     * Verifies the HMAC of the text. Always use this instead of comparing with {@code equals}, which can reveal the right
     * value through the time it takes.
     *
     * @param hmac the HMAC to verify
     * @param data the text, can be empty
     * @param key  the secret key
     * @return true if the HMAC is valid, false otherwise
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static boolean verify(byte[] hmac, String data, SecretKey key) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        return verify(hmac, Utf8.encode(data), key);
    }

    /**
     * Verifies the HMAC of the data. Always use this instead of comparing with {@code equals}, which can reveal the right
     * value through the time it takes.
     *
     * @param hmac the HMAC to verify
     * @param data the data, can be empty
     * @param key  the secret key. AES keys are also accepted, but only for HMACs that 0.10.x made with them. Use
     *             {@code KeyGeneratorUtil.generateHmacKey()} for new data
     * @return true if the HMAC is valid, false otherwise
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static boolean verify(byte[] hmac, byte[] data, SecretKey key) throws GeneralSecurityException {
        Objects.requireNonNull(hmac, "hmac cannot be null");
        return MessageDigest.isEqual(compute(data, key), hmac);
    }

    /**
     * Requires that the HMAC of the text is valid. Does the same as {@link #verify(byte[], String, SecretKey)}, but the
     * result cannot be ignored by mistake.
     *
     * @param hmac the HMAC to verify
     * @param data the text, can be empty
     * @param key  the secret key
     * @throws SignatureException if the HMAC is not valid
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static void requireValid(byte[] hmac, String data, SecretKey key) throws GeneralSecurityException {
        Objects.requireNonNull(data, "data cannot be null");
        requireValid(hmac, Utf8.encode(data), key);
    }

    /**
     * Requires that the HMAC of the data is valid. Does the same as {@link #verify(byte[], byte[], SecretKey)}, but the
     * result cannot be ignored by mistake.
     *
     * @param hmac the HMAC to verify
     * @param data the data, can be empty
     * @param key  the secret key. AES keys are also accepted, but only for HMACs that 0.10.x made with them. Use
     *             {@code KeyGeneratorUtil.generateHmacKey()} for new data
     * @throws SignatureException if the HMAC is not valid
     * @throws GeneralSecurityException if the key cannot be used
     */
    public static void requireValid(byte[] hmac, byte[] data, SecretKey key) throws GeneralSecurityException {
        if (!verify(hmac, data, key)) {
            throw new SignatureException("The HMAC is not valid");
        }
    }
}
