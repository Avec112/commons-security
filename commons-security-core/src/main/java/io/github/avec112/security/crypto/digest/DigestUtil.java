package io.github.avec112.security.crypto.digest;

import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Objects;
import org.apache.commons.lang3.Validate;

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
     * @throws GeneralSecurityException if an error happens
     */
    public static byte[] digest(String data) throws GeneralSecurityException {
        return digest(data, DigestAlgorithm.SHA_512_256);
    }

    /**
     * Create a digest
     * @param data content to digest
     * @param digestAlgorithm the hashing to use
     * @return digest as byte array
     * @throws GeneralSecurityException if an error happens
     */
    public static byte[] digest(String data, DigestAlgorithm digestAlgorithm) throws GeneralSecurityException {
        Validate.notBlank(data);

        return digest(data.getBytes(StandardCharsets.UTF_8), digestAlgorithm);
    }

    /**
     * Create SHA-512/256 digest
     * @param data content to digest, can be empty
     * @return SHA-512/256 digest as byte array
     * @throws GeneralSecurityException if an error happens
     */
    public static byte[] digest(byte[] data) throws GeneralSecurityException {
        return digest(data, DigestAlgorithm.SHA_512_256);
    }

    /**
     * Create a digest
     * @param data content to digest, can be empty
     * @param digestAlgorithm the hashing to use
     * @return digest as byte array
     * @throws GeneralSecurityException if an error happens
     */
    public static byte[] digest(byte[] data, DigestAlgorithm digestAlgorithm) throws GeneralSecurityException {
        Objects.requireNonNull(data);

        return messageDigest(digestAlgorithm).digest(data);
    }

    /**
     * Create SHA-512/256 digest of a stream, such as a large file. The stream is not closed.
     * @param data content to digest, can be empty
     * @return SHA-512/256 digest as byte array
     * @throws IOException if reading fails
     * @throws GeneralSecurityException if an error happens
     */
    public static byte[] digest(InputStream data) throws IOException, GeneralSecurityException {
        return digest(data, DigestAlgorithm.SHA_512_256);
    }

    /**
     * Create a digest of a stream, such as a large file. The stream is not closed.
     * @param data content to digest, can be empty
     * @param digestAlgorithm the hashing to use
     * @return digest as byte array
     * @throws IOException if reading fails
     * @throws GeneralSecurityException if an error happens
     */
    public static byte[] digest(InputStream data, DigestAlgorithm digestAlgorithm)
            throws IOException, GeneralSecurityException {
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
     * @throws GeneralSecurityException if an error happens
     */
    public static String base64Digest(String data) throws GeneralSecurityException {
        byte[] digest = digest(data);
        return EncodingUtil.base64Encode(digest);
    }

    /**
     * Create SHA-512/256 digest encoded with Base64
     * @param data content to digest, can be empty
     * @return SHA-512/256 digest encoded with Base64
     * @throws GeneralSecurityException if an error happens
     */
    public static String base64Digest(byte[] data) throws GeneralSecurityException {
        return EncodingUtil.base64Encode(digest(data));
    }

    /**
     * Create SHA-512/256 digest encoded with Hex
     * @param data content to digest
     * @return SHA-512/256 digest as byte array encoded with Hex
     * @throws GeneralSecurityException if an error happens
     */
    public static String hexDigest(String data) throws GeneralSecurityException {
        byte[] digest = digest(data);
        return EncodingUtil.hexEncode(digest);
    }

    /**
     * Create SHA-512/256 digest encoded with Hex
     * @param data content to digest, can be empty
     * @return SHA-512/256 digest encoded with Hex
     * @throws GeneralSecurityException if an error happens
     */
    public static String hexDigest(byte[] data) throws GeneralSecurityException {
        return EncodingUtil.hexEncode(digest(data));
    }

    private static MessageDigest messageDigest(DigestAlgorithm digestAlgorithm) throws GeneralSecurityException {
        Objects.requireNonNull(digestAlgorithm);
        return MessageDigest.getInstance(digestAlgorithm.getAlgorithm(), PROVIDER);
    }
}
