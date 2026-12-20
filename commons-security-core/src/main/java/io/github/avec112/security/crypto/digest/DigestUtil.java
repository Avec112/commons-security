package io.github.avec112.security.crypto.digest;

import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import io.github.avec112.security.internal.Utf8;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * This class might use algorithms from BouncyCastle so BouncyCastleProvider is added statically
 */
public class DigestUtil extends BouncyCastleProviderInitializer {

    private static final int BUFFER_LENGTH = 8 * 1024;

    private DigestUtil() {}

    /**
     * Create SHA-512/256 digest
     * @param data content to digest
     * @return SHA-512/256 digest as byte array
     */
    public static byte[] digest(String data) {
        return digest(data, DigestAlgorithm.SHA_512_256);
    }

    /**
     * Create a digest
     * @param data content to digest
     * @param digestAlgorithm the hashing to use
     * @return digest as byte array
     */
    public static byte[] digest(String data, DigestAlgorithm digestAlgorithm) {
        Objects.requireNonNull(data, "data cannot be null");

        return digest(Utf8.encode(data), digestAlgorithm);
    }

    /**
     * Create SHA-512/256 digest
     * @param data content to digest, can be empty
     * @return SHA-512/256 digest as byte array
     */
    public static byte[] digest(byte[] data) {
        return digest(data, DigestAlgorithm.SHA_512_256);
    }

    /**
     * Create a digest
     * @param data content to digest, can be empty
     * @param digestAlgorithm the hashing to use
     * @return digest as byte array
     */
    public static byte[] digest(byte[] data, DigestAlgorithm digestAlgorithm) {
        Objects.requireNonNull(data);

        return messageDigest(digestAlgorithm).digest(data);
    }

    /**
     * Create SHA-512/256 digest of a stream, such as a large file. The stream is not closed.
     * @param data content to digest, can be empty
     * @return SHA-512/256 digest as byte array
     * @throws IOException if reading fails
     */
    public static byte[] digest(InputStream data) throws IOException {
        return digest(data, DigestAlgorithm.SHA_512_256);
    }

    /**
     * Create a digest of a stream, such as a large file. The stream is not closed.
     * @param data content to digest, can be empty
     * @param digestAlgorithm the hashing to use
     * @return digest as byte array
     * @throws IOException if reading fails
     */
    public static byte[] digest(InputStream data, DigestAlgorithm digestAlgorithm) throws IOException {
        Objects.requireNonNull(data);

        MessageDigest digest = messageDigest(digestAlgorithm);
        byte[] buffer = new byte[BUFFER_LENGTH];
        int length;
        while ((length = data.read(buffer)) != -1) {
            digest.update(buffer, 0, length);
        }
        return digest.digest();
    }

    /**
     * Create SHA-512/256 digest encoded with Base64
     * @param data content to digest
     * @return SHA-512/256 digest as byte array encoded with Base64
     */
    public static String base64Digest(String data) {
        byte[] digest = digest(data);
        return EncodingUtil.base64Encode(digest);
    }

    /**
     * Create SHA-512/256 digest encoded with Base64
     * @param data content to digest, can be empty
     * @return SHA-512/256 digest encoded with Base64
     */
    public static String base64Digest(byte[] data) {
        return EncodingUtil.base64Encode(digest(data));
    }

    /**
     * Create SHA-512/256 digest encoded with Hex
     * @param data content to digest
     * @return SHA-512/256 digest as byte array encoded with Hex
     */
    public static String hexDigest(String data) {
        byte[] digest = digest(data);
        return EncodingUtil.hexEncode(digest);
    }

    /**
     * Create SHA-512/256 digest encoded with Hex
     * @param data content to digest, can be empty
     * @return SHA-512/256 digest encoded with Hex
     */
    public static String hexDigest(byte[] data) {
        return EncodingUtil.hexEncode(digest(data));
    }

    /** The algorithm is fixed, and the provider is the one of the library, so it cannot fail. */
    private static MessageDigest messageDigest(DigestAlgorithm digestAlgorithm) {
        Objects.requireNonNull(digestAlgorithm);
        try {
            return MessageDigest.getInstance(digestAlgorithm.getAlgorithm(), PROVIDER);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("The digest cannot be created", e);
        }
    }
}
