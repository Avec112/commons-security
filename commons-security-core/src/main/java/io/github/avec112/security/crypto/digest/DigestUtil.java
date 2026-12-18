package io.github.avec112.security.crypto.digest;

import io.github.avec112.security.crypto.BouncyCastleProviderInitializer;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Objects;
import org.apache.commons.lang3.Validate;

/**
 * This class might use algorithms from BouncyCastle so BouncyCastleProvider is added statically
 */
public class DigestUtil extends BouncyCastleProviderInitializer {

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
        Objects.requireNonNull(digestAlgorithm);

        MessageDigest digest = MessageDigest.getInstance(digestAlgorithm.getAlgorithm(), PROVIDER);
        return digest.digest(data.getBytes(StandardCharsets.UTF_8));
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
     * Create SHA-512/256 digest encoded with Hex
     * @param data content to digest
     * @return SHA-512/256 digest as byte array encoded with Hex
     * @throws GeneralSecurityException if an error happens
     */
    public static String hexDigest(String data) throws GeneralSecurityException {
        byte[] digest = digest(data);
        return EncodingUtil.hexEncode(digest);
    }
}
