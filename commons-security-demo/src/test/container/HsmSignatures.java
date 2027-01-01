import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.InvalidKeyException;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/** Signs with keys that cannot leave the HSM. The arguments say where the HSM and BouncyCastle are registered: first or last. */
public class HsmSignatures {

    private static final String TEXT = "data";

    public static void main(String[] args) throws Exception {
        register(new BouncyCastleProvider(), args[1]);
        Provider hsm = Security.getProvider("SunPKCS11").configure("/hsm/pkcs11.cfg");
        register(hsm, args[0]);
        KeyStore keyStore = KeyStore.getInstance("PKCS11", hsm);
        keyStore.load(null, "1234".toCharArray());

        Map<String, byte[]> signatures = new LinkedHashMap<>();
        for (String alias : List.of("rsa", "secp256r1", "secp384r1", "secp521r1")) {
            PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, null);
            PublicKey publicKey = keyStore.getCertificate(alias).getPublicKey();
            require(privateKey.getEncoded() == null, alias + " can leave the HSM, so the test does not show anything");

            byte[] signature;
            if (alias.equals("rsa")) {
                signature = SignatureUtil.sign(TEXT, privateKey);
                require(SignatureUtil.verify(signature, TEXT, publicKey), "rsa: not valid with the HSM registered");
            } else {
                signature = SignatureUtil.signEcdsa(TEXT, privateKey, publicKey);
                requireAdvice(privateKey);
            }
            signatures.put(alias, signature);
        }

        // SunPKCS11 rejects one in four valid P-521 signatures when it verifies them, which it does if it is first
        Security.removeProvider(hsm.getName());
        for (Map.Entry<String, byte[]> entry : signatures.entrySet()) {
            String alias = entry.getKey();
            PublicKey publicKey = keyStore.getCertificate(alias).getPublicKey();
            require(SignatureUtil.verify(entry.getValue(), TEXT, publicKey), alias + ": the signature is not valid");
            require(!SignatureUtil.verify(entry.getValue(), "other", publicKey), alias + ": valid for other data");
            System.out.println("ok      " + alias);
        }
    }

    private static void register(Provider provider, String position) {
        if (position.equals("first")) {
            Security.insertProviderAt(provider, 1);
        } else {
            Security.addProvider(provider);
        }
    }

    private static void requireAdvice(PrivateKey privateKey) throws Exception {
        try {
            SignatureUtil.sign(TEXT, privateKey);
        } catch (InvalidKeyException e) {
            require(e.getMessage().contains("signEcdsa(data, privateKey, publicKey)"), "Wrong message: " + e.getMessage());
            return;
        }
        // If Java starts to give the curve, the README and the Javadoc must be changed
        throw new AssertionError("sign() works with an EC key in the HSM");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
