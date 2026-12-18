package io.github.avec112.security.crypto;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Properties;

/** Data encrypted and signed by the released version 0.9.0. */
public final class OldData extends BouncyCastleProviderInitializer {

    public static final PlainText PLAIN_TEXT = new PlainText("Old data");
    public static final Password PASSWORD = new Password("OldPassword123");

    private static final Properties DATA = load();

    private OldData() {}

    public static String get(String key) {
        String value = DATA.getProperty(key);
        if (value == null) {
            throw new IllegalArgumentException("No test data for " + key);
        }
        return value;
    }

    public static PrivateKey rsaPrivateKey() throws GeneralSecurityException {
        return privateKey("RSA", "rsa.privateKey");
    }

    public static PrivateKey ecPrivateKey() throws GeneralSecurityException {
        return privateKey("EC", "ec.privateKey");
    }

    /** The public key for the signature stored under the same key. */
    public static PublicKey publicKey(String algorithm, String key) throws GeneralSecurityException {
        byte[] encoded = Base64.getDecoder().decode(get(key + ".publicKey"));
        return KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(encoded));
    }

    public static byte[] signature(String key) {
        return Base64.getDecoder().decode(get(key));
    }

    private static PrivateKey privateKey(String algorithm, String key) throws GeneralSecurityException {
        byte[] encoded = Base64.getDecoder().decode(get(key));
        return KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(encoded));
    }

    private static Properties load() {
        try (InputStream input = OldData.class.getResourceAsStream("/data-from-0.9.0.properties")) {
            Properties properties = new Properties();
            properties.load(input);
            return properties;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
