package io.github.avec112.security.internal;

import java.security.Key;
import java.security.PrivateKey;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/** Recognizes ML-DSA-87 keys, whichever provider made them. */
public class MlDsa87 {

    public static final ASN1ObjectIdentifier ID = NISTObjectIdentifiers.id_ml_dsa_87;

    private MlDsa87() {}

    /**
     * The JDK calls ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys {@code ML-DSA}, so the parameter set is read from the encoded
     * key. A key that only says {@code ML-DSA} and cannot be exported, such as one in an HSM, is not accepted.
     *
     * @param key a public or private key
     * @return true if it is an ML-DSA-87 key
     */
    public static boolean isKey(Key key) {
        if ("ML-DSA-87".equalsIgnoreCase(key.getAlgorithm())) {
            return true;
        }
        byte[] encoded = "ML-DSA".equalsIgnoreCase(key.getAlgorithm()) ? key.getEncoded() : null;
        if (encoded == null) {
            return false;
        }
        try {
            return ID.equals((key instanceof PrivateKey
                            ? PrivateKeyInfo.getInstance(encoded).getPrivateKeyAlgorithm()
                            : SubjectPublicKeyInfo.getInstance(encoded).getAlgorithm())
                    .getAlgorithm());
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}
