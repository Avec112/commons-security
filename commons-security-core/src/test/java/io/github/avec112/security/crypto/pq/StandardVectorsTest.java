package io.github.avec112.security.crypto.pq;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.PemBlock;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Properties;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.hpke.HPKE;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Examples from the standards, and from an independent implementation of them. X-Wing is still a draft, so an update of BouncyCastle could change it. If that happens,
 * existing data becomes unreadable, see {@code CompatibilityTest}.
 */
class StandardVectorsTest {

    private static final Properties VECTORS = new Properties();

    @BeforeAll
    static void loadVectors() throws IOException {
        try (InputStream input = StandardVectorsTest.class.getResourceAsStream("/post-quantum-vectors.properties")) {
            VECTORS.load(input);
        }
    }

    @Test
    void signatureFromRfc10073() throws Exception {
        AlgorithmIdentifier algorithm = new AlgorithmIdentifier(new ASN1ObjectIdentifier("1.3.6.1.5.5.7.6.48"));
        byte[] encoded = new SubjectPublicKeyInfo(algorithm, base64("signature.publicKey")).getEncoded();
        PublicKey publicKey = KeyStorageUtil.publicKeyFromBase64(EncodingUtil.base64Encode(encoded));

        assertThat(SignatureUtil.verifyPostQuantum(base64("signature"), base64("signature.message"), publicKey))
                .isTrue();
    }

    /** The draft only has examples with ChaCha20-Poly1305. The key agreement is the same as with AES-256-GCM. */
    @Test
    void xWingFromHpkeDraft() throws Exception {
        HPKE hpke = new HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_CHACHA20_POLY1305);
        AsymmetricCipherKeyPair keys = hpke.deserializePrivateKey(hex("hpke.privateKey"), null);

        assertThat(hpke.serializePublicKey(keys.getPublic())).isEqualTo(hex("hpke.publicKey"));
        assertThat(hpke.setupBaseR(hex("hpke.encapsulatedKey"), keys, hex("hpke.info"))
                        .open(hex("hpke.associatedData"), hex("hpke.cipherText")))
                .isEqualTo(hex("hpke.plainText"));
    }

    /** Encrypted without BouncyCastle, so this covers the whole format: X-Wing, HPKE, AES-256-GCM, info and version. */
    @Test
    void decryptsDataFromAnIndependentImplementation() throws Exception {
        PrivateKey privateKey =
                KeyStorageUtil.privateKeyFromPem(PemBlock.format(base64("independent.privateKey"), "PRIVATE KEY"));
        PostQuantumCipher cipher = PostQuantumCipher.withDefaults();
        CipherText withoutContext = new CipherText(VECTORS.getProperty("independent.cipherText"));
        CipherText withContext = new CipherText(VECTORS.getProperty("independent.associatedData.cipherText"));

        assertThat(cipher.decrypt(withoutContext, privateKey).getValue()).isEqualTo("Independent æøå");
        assertThat(cipher.withAssociatedData("context".getBytes(StandardCharsets.UTF_8))
                        .decrypt(withContext, privateKey)
                        .getValue())
                .isEqualTo("Independent æøå");
    }

    private static byte[] base64(String name) {
        return EncodingUtil.base64Decode(VECTORS.getProperty(name));
    }

    private static byte[] hex(String name) throws Exception {
        return EncodingUtil.hexDecode(VECTORS.getProperty(name));
    }
}
