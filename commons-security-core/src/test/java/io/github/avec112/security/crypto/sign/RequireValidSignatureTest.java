package io.github.avec112.security.crypto.sign;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.security.SignatureException;
import java.util.List;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** The methods that throw, so that a check cannot be forgotten. */
class RequireValidSignatureTest {

    private static final String TEXT = "Signed text";
    private static final byte[] BYTES = TEXT.getBytes(StandardCharsets.UTF_8);

    interface TextCheck {
        void check(byte[] signature, String data, PublicKey publicKey) throws GeneralSecurityException;
    }

    interface BytesCheck {
        void check(byte[] signature, byte[] data, PublicKey publicKey) throws GeneralSecurityException;
    }

    /** The method for all keys, and the one for each algorithm. */
    static Stream<Arguments> checks() {
        KeyPair rsa = KeyGeneratorUtil.generateRsaKeyPair2048();
        KeyPair ec = KeyGeneratorUtil.generateEcKeyPair();
        KeyPair ed25519 = KeyGeneratorUtil.generateEd25519KeyPair();
        KeyPair postQuantum = KeyGeneratorUtil.generatePostQuantumSigningKeyPair();
        return Stream.of(
                check("RSA", rsa, SignatureUtil::requireValidRsa, SignatureUtil::requireValidRsa),
                check("ECDSA", ec, SignatureUtil::requireValidEcdsa, SignatureUtil::requireValidEcdsa),
                check("Ed25519", ed25519, SignatureUtil::requireValidEd25519, SignatureUtil::requireValidEd25519),
                check(
                        "post-quantum",
                        postQuantum,
                        SignatureUtil::requireValidPostQuantum,
                        SignatureUtil::requireValidPostQuantum),
                check("any, RSA", rsa, SignatureUtil::requireValid, SignatureUtil::requireValid),
                check("any, EC", ec, SignatureUtil::requireValid, SignatureUtil::requireValid),
                check("any, Ed25519", ed25519, SignatureUtil::requireValid, SignatureUtil::requireValid),
                check("any, post-quantum", postQuantum, SignatureUtil::requireValid, SignatureUtil::requireValid),
                check("facade", ed25519, CryptoUtil::requireValidSignature, CryptoUtil::requireValidSignature));
    }

    private static Arguments check(String name, KeyPair keys, TextCheck text, BytesCheck bytes) {
        return Arguments.of(name, keys, text, bytes);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("checks")
    void onlyAcceptsAValidSignature(String name, KeyPair keys, TextCheck text, BytesCheck bytes) throws Exception {
        PublicKey publicKey = keys.getPublic();
        byte[] signature = SignatureUtil.sign(TEXT, keys.getPrivate());
        byte[] altered = signature.clone();
        altered[altered.length / 2] ^= 1;

        assertThatCode(() -> text.check(signature, TEXT, publicKey)).doesNotThrowAnyException();
        assertThatCode(() -> bytes.check(signature, BYTES, publicKey)).doesNotThrowAnyException();

        assertNotValid(() -> text.check(signature, "Other text", publicKey));
        assertNotValid(() -> bytes.check(signature, new byte[0], publicKey));
        assertNotValid(() -> text.check(altered, TEXT, publicKey));
        assertNotValid(() -> bytes.check(altered, BYTES, publicKey));
        assertNotValid(() -> text.check(new byte[0], TEXT, publicKey));
        assertNotValid(() -> bytes.check(new byte[] {1, 2, 3}, BYTES, publicKey));
    }

    /** The provider throws for an ECDSA signature that is not DER. An error in hardware looks the same. */
    @Test
    void keepsTheExceptionFromTheProvider() throws Exception {
        PublicKey publicKey = KeyGeneratorUtil.generateEcKeyPair().getPublic();
        byte[] malformed = {1, 2, 3};

        assertThat(SignatureUtil.verify(malformed, TEXT, publicKey)).isFalse();
        assertThat(SignatureUtil.verifyEcdsa(malformed, BYTES, publicKey)).isFalse();
        for (ThrowingCallable check : List.<ThrowingCallable>of(
                () -> SignatureUtil.requireValid(malformed, TEXT, publicKey),
                () -> SignatureUtil.requireValid(malformed, BYTES, publicKey),
                () -> SignatureUtil.requireValidEcdsa(malformed, TEXT, publicKey),
                () -> SignatureUtil.requireValidEcdsa(malformed, BYTES, publicKey),
                () -> CryptoUtil.requireValidSignature(malformed, TEXT, publicKey))) {
            assertNotValid(check);
            assertThatThrownBy(check).hasCauseInstanceOf(SignatureException.class);
        }
    }

    @Test
    void rejectsKeysForOtherAlgorithms() throws Exception {
        KeyPair ec = KeyGeneratorUtil.generateEcKeyPair();
        KeyPair xWing = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
        byte[] signature = SignatureUtil.sign(TEXT, ec.getPrivate());

        assertThatThrownBy(() -> SignatureUtil.requireValidRsa(signature, TEXT, ec.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> SignatureUtil.requireValid(signature, TEXT, xWing.getPublic()))
                .isInstanceOf(InvalidKeyException.class);
    }

    private static void assertNotValid(ThrowingCallable check) {
        assertThatThrownBy(check)
                .isExactlyInstanceOf(SignatureException.class)
                .hasMessage("The signature is not valid");
    }
}
