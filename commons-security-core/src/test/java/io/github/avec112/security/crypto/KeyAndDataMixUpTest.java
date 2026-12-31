package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.hybrid.HybridEncryptionResult;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Every type of key with every method: the right result or the documented exception, and never other data. */
class KeyAndDataMixUpTest {

    private static final String TEXT = "Secret";

    private static final Map<String, KeyPair> KEYS = new LinkedHashMap<>();

    @BeforeAll
    static void createKeys() {
        KEYS.put("RSA", KeyGeneratorUtil.generateRsaKeyPair2048());
        KEYS.put("EC 256", KeyGeneratorUtil.generateSecp256r1KeyPair());
        KEYS.put("EC 384", KeyGeneratorUtil.generateSecp384r1KeyPair());
        KEYS.put("EC 521", KeyGeneratorUtil.generateSecp521r1KeyPair());
        KEYS.put("Ed25519", KeyGeneratorUtil.generateEd25519KeyPair());
        KEYS.put("X-Wing", KeyGeneratorUtil.generateXWingKeyPair());
        KEYS.put("ML-DSA", KeyGeneratorUtil.generateMlDsa65Ed25519KeyPair());
        KEYS.put("ML-DSA-87", KeyGeneratorUtil.generateMlDsa87KeyPair());
    }

    enum Method {
        RSA("RSA") {
            @Override
            String encrypt(PublicKey key) throws Exception {
                return CryptoUtil.rsaEncrypt(new PlainText(TEXT), key).getValue();
            }

            @Override
            PlainText decrypt(String data, PrivateKey key) throws Exception {
                return CryptoUtil.rsaDecrypt(new CipherText(data), key);
            }
        },
        HYBRID("RSA") {
            @Override
            String encrypt(PublicKey key) throws Exception {
                return CryptoUtil.hybridEncrypt(new PlainText(TEXT), key).toJson();
            }

            @Override
            PlainText decrypt(String data, PrivateKey key) throws Exception {
                return CryptoUtil.hybridDecrypt(HybridEncryptionResult.fromJson(data), key);
            }
        },
        ECIES("EC") {
            @Override
            String encrypt(PublicKey key) throws Exception {
                return CryptoUtil.eciesEncrypt(new PlainText(TEXT), key).getValue();
            }

            @Override
            PlainText decrypt(String data, PrivateKey key) throws Exception {
                return CryptoUtil.eciesDecrypt(new CipherText(data), key);
            }
        },
        POST_QUANTUM("X-Wing") {
            @Override
            String encrypt(PublicKey key) throws Exception {
                return CryptoUtil.postQuantumEncrypt(new PlainText(TEXT), key).getValue();
            }

            @Override
            PlainText decrypt(String data, PrivateKey key) throws Exception {
                return CryptoUtil.postQuantumDecrypt(new CipherText(data), key);
            }
        };

        private final String keyType;

        Method(String keyType) {
            this.keyType = keyType;
        }

        abstract String encrypt(PublicKey key) throws Exception;

        abstract PlainText decrypt(String data, PrivateKey key) throws Exception;
    }

    @ParameterizedTest
    @EnumSource(Method.class)
    void encryptionOnlyAcceptsItsOwnKeys(Method method) throws Exception {
        for (Map.Entry<String, KeyPair> key : KEYS.entrySet()) {
            if (key.getKey().startsWith(method.keyType)) {
                assertThat(method.encrypt(key.getValue().getPublic())).isNotBlank();
            } else {
                assertThatThrownBy(() -> method.encrypt(key.getValue().getPublic()))
                        .as("%s with a key for %s", method, key.getKey())
                        .isInstanceOf(BadCipherConfigurationException.class);
            }
        }
    }

    @ParameterizedTest
    @EnumSource(Method.class)
    void onlyTheRightMethodAndKeyDecrypt(Method method) throws Exception {
        for (Map.Entry<String, KeyPair> key : KEYS.entrySet()) {
            if (key.getKey().startsWith(method.keyType)) {
                assertOnlyDecryptedBy(
                        method, key.getKey(), method.encrypt(key.getValue().getPublic()));
            }
        }
    }

    private static void assertOnlyDecryptedBy(Method method, String keyName, String data) throws Exception {
        for (Method other : Method.values()) {
            for (Map.Entry<String, KeyPair> key : KEYS.entrySet()) {
                PrivateKey privateKey = key.getValue().getPrivate();
                if (other == method && key.getKey().equals(keyName)) {
                    assertThat(other.decrypt(data, privateKey).getValue()).isEqualTo(TEXT);
                } else {
                    assertThatThrownBy(() -> other.decrypt(data, privateKey))
                            .as("%s for %s, decrypted by %s with %s", method, keyName, other, key.getKey())
                            .isInstanceOfAny(BadCipherTextException.class, BadCipherConfigurationException.class);
                }
            }
        }
    }

    @Test
    void aesDataIsNotMixedUpWithOtherData() throws Exception {
        SecretKey aesKey = KeyGeneratorUtil.generateAesKey();
        Password password = new Password("password");
        List<String> aesData = List.of(
                CryptoUtil.aesEncrypt(new PlainText(TEXT), aesKey).getValue(),
                CryptoUtil.aesEncrypt(new PlainText(TEXT), password).getValue());

        for (Method method : Method.values()) {
            for (Map.Entry<String, KeyPair> key : KEYS.entrySet()) {
                for (String data : aesData) {
                    assertThatThrownBy(() -> method.decrypt(data, key.getValue().getPrivate()))
                            .as("AES data decrypted by %s with %s", method, key.getKey())
                            .isInstanceOfAny(BadCipherTextException.class, BadCipherConfigurationException.class);
                }
                if (key.getKey().startsWith(method.keyType)) {
                    CipherText other =
                            new CipherText(method.encrypt(key.getValue().getPublic()));
                    assertThatThrownBy(() -> CryptoUtil.aesDecrypt(other, aesKey))
                            .as("%s data", method)
                            .isInstanceOf(BadCipherTextException.class);
                    assertThatThrownBy(() -> CryptoUtil.aesDecrypt(other, password))
                            .as("%s data", method)
                            .isInstanceOf(BadCipherTextException.class);
                }
            }
        }
        assertThatThrownBy(() -> CryptoUtil.aesDecrypt(new CipherText(aesData.get(0)), password))
                .isInstanceOf(BadCipherTextException.class);
        assertThatThrownBy(() -> CryptoUtil.aesDecrypt(new CipherText(aesData.get(1)), aesKey))
                .isInstanceOf(BadCipherTextException.class);
    }

    /** A signature from another type of key is an invalid signature, since the key itself is supported. */
    @Test
    void signaturesFromOtherKeysAreInvalid() throws Exception {
        for (Map.Entry<String, KeyPair> signer : KEYS.entrySet()) {
            if (signer.getKey().equals("X-Wing")) {
                continue;
            }
            byte[] signature = CryptoUtil.sign(TEXT, signer.getValue().getPrivate());
            for (Map.Entry<String, KeyPair> verifier : KEYS.entrySet()) {
                PublicKey key = verifier.getValue().getPublic();
                String description = signer.getKey() + " verified with " + verifier.getKey();
                if (verifier.getKey().equals("X-Wing")) {
                    assertThatThrownBy(() -> CryptoUtil.verify(signature, TEXT, key))
                            .as(description)
                            .isInstanceOf(InvalidKeyException.class);
                } else if (verifier.getKey().equals(signer.getKey())) {
                    assertThat(CryptoUtil.verify(signature, TEXT, key))
                            .as(description)
                            .isTrue();
                } else {
                    assertThat(CryptoUtil.verify(signature, TEXT, key))
                            .as(description)
                            .isFalse();
                    assertThatThrownBy(() -> CryptoUtil.requireValidSignature(signature, TEXT, key))
                            .as(description)
                            .isInstanceOf(SignatureException.class);
                }
            }
        }
    }

    interface Sign {
        byte[] sign(String data, PrivateKey key) throws Exception;
    }

    interface Verify {
        boolean verify(byte[] signature, String data, PublicKey key) throws Exception;
    }

    record SignatureMethod(String keyType, Sign sign, Verify verify) {}

    @Test
    void methodsForOneAlgorithmRejectOtherKeys() throws Exception {
        List<SignatureMethod> methods = List.of(
                new SignatureMethod("RSA", SignatureUtil::signRsa, SignatureUtil::verifyRsa),
                new SignatureMethod("EC", SignatureUtil::signEcdsa, SignatureUtil::verifyEcdsa),
                new SignatureMethod("Ed25519", SignatureUtil::signEd25519, SignatureUtil::verifyEd25519),
                new SignatureMethod("ML-DSA", SignatureUtil::signPostQuantum, SignatureUtil::verifyPostQuantum));

        for (SignatureMethod method : methods) {
            for (Map.Entry<String, KeyPair> key : KEYS.entrySet()) {
                KeyPair pair = key.getValue();
                String description = method.keyType() + " with a key for " + key.getKey();
                if (key.getKey().startsWith(method.keyType())) {
                    byte[] signature = method.sign().sign(TEXT, pair.getPrivate());
                    assertThat(method.verify().verify(signature, TEXT, pair.getPublic()))
                            .as(description)
                            .isTrue();
                } else {
                    assertThatThrownBy(() -> method.sign().sign(TEXT, pair.getPrivate()))
                            .as(description)
                            .isInstanceOf(InvalidKeyException.class);
                    assertThatThrownBy(() -> method.verify().verify(new byte[64], TEXT, pair.getPublic()))
                            .as(description)
                            .isInstanceOf(InvalidKeyException.class);
                }
            }
        }
    }
}
