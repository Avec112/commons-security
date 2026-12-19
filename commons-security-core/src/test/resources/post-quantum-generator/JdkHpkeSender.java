import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.XECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Created the samples named "independent" in post-quantum-vectors.properties. It is written from RFC 9180 (HPKE) and
 * draft-connolly-cfrg-xwing-kem, and only uses the JDK, so neither BouncyCastle nor commons-security is involved.
 *
 * <p>It is not part of the build, since ML-KEM requires JDK 24 or higher. The argument is the Base64 encoded X.509 public
 * key: {@code java JdkHpkeSender.java <public key>}. The result is different each time.
 */
public class JdkHpkeSender {

    private static final int ML_KEM_PUBLIC_KEY_LENGTH = 1184;
    private static final int X25519_LENGTH = 32;
    private static final byte[] X_WING_LABEL = HexFormat.of().parseHex("5c2e2f2f5e5c");
    // KEM X-Wing (0x647a), KDF HKDF-SHA256 (0x0001), AEAD AES-256-GCM (0x0002)
    private static final byte[] SUITE_ID = concat(ascii("HPKE"), HexFormat.of().parseHex("647a00010002"));

    private static final byte[] INFO = ascii("commons-security PQ v1");
    private static final byte[] PLAIN_TEXT = "Independent æøå".getBytes(StandardCharsets.UTF_8);

    public static void main(String[] args) throws Exception {
        byte[] encoded = Base64.getDecoder().decode(args[0]);
        byte[] publicKey =
                Arrays.copyOfRange(encoded, encoded.length - ML_KEM_PUBLIC_KEY_LENGTH - X25519_LENGTH, encoded.length);

        System.out.println("independent.publicKey=" + args[0]);
        System.out.println("independent.cipherText=v1." + base64(seal(publicKey, new byte[0])));
        System.out.println("independent.associatedData.cipherText=v1." + base64(seal(publicKey, ascii("context"))));
    }

    private static byte[] seal(byte[] publicKey, byte[] associatedData) throws Exception {
        // X-Wing encapsulation
        byte[] mlKemPublicKey = Arrays.copyOf(publicKey, ML_KEM_PUBLIC_KEY_LENGTH);
        byte[] x25519PublicKey = Arrays.copyOfRange(publicKey, ML_KEM_PUBLIC_KEY_LENGTH, publicKey.length);

        // The prefixes are the X.509 headers for ML-KEM-768 and X25519
        PublicKey mlKemKey = KeyFactory.getInstance("ML-KEM")
                .generatePublic(new X509EncodedKeySpec(
                        concat(HexFormat.of().parseHex("308204b2300b0609608648016503040402038204a100"), mlKemPublicKey)));
        KEM.Encapsulated mlKem =
                KEM.getInstance("ML-KEM").newEncapsulator(mlKemKey).encapsulate();

        KeyPair ephemeral = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        KeyAgreement agreement = KeyAgreement.getInstance("X25519");
        agreement.init(ephemeral.getPrivate());
        agreement.doPhase(
                KeyFactory.getInstance("X25519")
                        .generatePublic(new X509EncodedKeySpec(
                                concat(HexFormat.of().parseHex("302a300506032b656e032100"), x25519PublicKey))),
                true);
        byte[] x25519CipherText = littleEndian(((XECPublicKey) ephemeral.getPublic()).getU());

        byte[] sharedSecret = MessageDigest.getInstance("SHA3-256")
                .digest(concat(
                        mlKem.key().getEncoded(),
                        agreement.generateSecret(),
                        x25519CipherText,
                        x25519PublicKey,
                        X_WING_LABEL));

        // HPKE key schedule in base mode
        byte[] context = concat(
                new byte[] {0},
                labeledExtract(new byte[0], "psk_id_hash", new byte[0]),
                labeledExtract(new byte[0], "info_hash", INFO));
        byte[] secret = labeledExtract(sharedSecret, "secret", new byte[0]);
        byte[] key = labeledExpand(secret, "key", context, 32);
        byte[] nonce = labeledExpand(secret, "base_nonce", context, 12);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(associatedData);
        return concat(mlKem.encapsulation(), x25519CipherText, cipher.doFinal(PLAIN_TEXT));
    }

    private static byte[] labeledExtract(byte[] salt, String label, byte[] input) throws Exception {
        return hmac(
                salt.length == 0 ? new byte[32] : salt, concat(ascii("HPKE-v1"), SUITE_ID, ascii(label), input));
    }

    /** One round of HKDF-Expand is enough, since no more than 32 bytes are needed. */
    private static byte[] labeledExpand(byte[] secret, String label, byte[] info, int length) throws Exception {
        byte[] labeledInfo =
                concat(new byte[] {0, (byte) length}, ascii("HPKE-v1"), SUITE_ID, ascii(label), info, new byte[] {1});
        return Arrays.copyOf(hmac(secret, labeledInfo), length);
    }

    private static byte[] hmac(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    private static byte[] littleEndian(BigInteger value) {
        byte[] result = new byte[X25519_LENGTH];
        for (int i = 0; i < result.length; i++) {
            result[i] = value.shiftRight(8 * i).byteValue();
        }
        return result;
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    private static byte[] ascii(String text) {
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    private static String base64(byte[] data) {
        return Base64.getEncoder().encodeToString(data);
    }
}
