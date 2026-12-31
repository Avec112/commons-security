package io.github.avec112.security.crypto.mac;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.SignatureException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HmacUtilTest {

    private static final String DATA = "data";

    @TempDir
    private Path directory;

    /** Test case 1 in RFC 4231. */
    @Test
    void usesHmacSha256() throws Exception {
        byte[] keyBytes = new byte[20];
        Arrays.fill(keyBytes, (byte) 0x0b);

        byte[] hmac = CryptoUtil.hmac("Hi There", new SecretKeySpec(keyBytes, "HmacSHA256"));

        assertThat(hmac)
                .isEqualTo(HexFormat.of().parseHex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));
    }

    @Test
    void verifiesOnlyTheSameDataAndKey() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateHmacKey();
        byte[] hmac = CryptoUtil.hmac(DATA, key);

        assertThat(CryptoUtil.verifyHmac(hmac, DATA, key)).isTrue();
        assertThat(CryptoUtil.verifyHmac(hmac, "other", key)).isFalse();
        assertThat(CryptoUtil.verifyHmac(hmac, DATA, KeyGeneratorUtil.generateHmacKey()))
                .isFalse();
        assertThat(CryptoUtil.verifyHmac(Arrays.copyOf(hmac, 31), DATA, key)).isFalse();
        assertThat(CryptoUtil.verifyHmac(new byte[0], DATA, key)).isFalse();
    }

    @Test
    void requireValidThrowsUnlessTheHmacIsValid() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateHmacKey();
        SecretKey otherKey = KeyGeneratorUtil.generateHmacKey();
        byte[] bytes = DATA.getBytes(StandardCharsets.UTF_8);
        byte[] hmac = CryptoUtil.hmac(DATA, key);

        CryptoUtil.requireValidHmac(hmac, DATA, key);
        CryptoUtil.requireValidHmac(hmac, bytes, key);

        assertNotValid(() -> CryptoUtil.requireValidHmac(hmac, "other", key));
        assertNotValid(() -> CryptoUtil.requireValidHmac(hmac, new byte[0], key));
        assertNotValid(() -> CryptoUtil.requireValidHmac(hmac, DATA, otherKey));
        assertNotValid(() -> CryptoUtil.requireValidHmac(hmac, bytes, otherKey));
        assertNotValid(() -> CryptoUtil.requireValidHmac(Arrays.copyOf(hmac, 31), DATA, key));
        assertNotValid(() -> CryptoUtil.requireValidHmac(new byte[0], bytes, key));
    }

    private static void assertNotValid(ThrowingCallable check) {
        assertThatThrownBy(check).isExactlyInstanceOf(SignatureException.class).hasMessage("The HMAC is not valid");
    }

    @Test
    void acceptsBytes() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateHmacKey();
        byte[] data = {0, -1};

        assertThat(HmacUtil.verify(HmacUtil.hmac(data, key), data, key)).isTrue();
        assertThat(HmacUtil.verify(HmacUtil.hmac(new byte[0], key), new byte[0], key))
                .isTrue();
    }

    @Test
    void rejectsWeakKeysButNotBlankText() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateHmacKey();

        assertThatThrownBy(() -> HmacUtil.hmac(DATA, new SecretKeySpec(new byte[15], "HmacSHA256")))
                .isInstanceOf(InvalidKeyException.class);
        assertThat(HmacUtil.hmac(" ", key)).isEqualTo(HmacUtil.hmac(new byte[] {' '}, key));
        assertThatThrownBy(() -> HmacUtil.hmac(DATA, null)).isInstanceOf(NullPointerException.class);
    }

    @Test
    void generatesAndStoresKeys() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateHmacKey();
        Password password = new Password("password");
        Path plain = directory.resolve("plain");
        Path encrypted = directory.resolve("encrypted");

        KeyStorageUtil.saveHmacKey(key, plain);
        KeyStorageUtil.saveHmacKeyEncrypted(key, password, encrypted);

        assertThat(key.getEncoded()).hasSize(32);
        assertThat(key.getAlgorithm()).isEqualTo("HmacSHA256");
        assertThat(KeyStorageUtil.loadHmacKey(plain)).isEqualTo(key);
        assertThat(KeyStorageUtil.loadHmacKeyEncrypted(encrypted, password)).isEqualTo(key);
        assertThatThrownBy(() -> KeyStorageUtil.loadHmacKeyEncrypted(encrypted, new Password("wrong")))
                .isInstanceOf(BadCipherTextException.class);
    }

    /** 0.10.0 accepted AES keys, so their HMACs must still be verified, but no new ones are made. */
    @Test
    void aesKeysOnlyVerify() throws Exception {
        SecretKey aesKey = KeyGeneratorUtil.generateAesKey();
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(aesKey.getEncoded(), "HmacSHA256"));
        byte[] old = mac.doFinal(DATA.getBytes(java.nio.charset.StandardCharsets.UTF_8));

        assertThatThrownBy(() -> HmacUtil.hmac(DATA, aesKey)).isInstanceOf(InvalidKeyException.class);
        assertThatThrownBy(() -> CryptoUtil.hmac(DATA.getBytes(java.nio.charset.StandardCharsets.UTF_8), aesKey))
                .isInstanceOf(InvalidKeyException.class);
        assertThat(HmacUtil.verify(old, DATA, aesKey)).isTrue();
        assertThat(CryptoUtil.verifyHmac(old, DATA, aesKey)).isTrue();
    }

    /** The key says that it is for another algorithm, so it must not silently give HMAC-SHA256. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "HmacSHA512",
                "HmacSHA384",
                "HMAC-SHA512",
                "hmacsha512",
                "HmacSHA3-256",
                "HmacSHA512/256",
                "HmacMD5",
                "SHA512HMAC",
                "HS512",
                "1.2.840.113549.2.11"
            })
    void keysForOtherHmacAlgorithmsAreRejected(String algorithm) throws Exception {
        SecretKey key = new SecretKeySpec(new byte[64], algorithm);
        byte[] valid = CryptoUtil.hmac(DATA, new SecretKeySpec(new byte[64], "HmacSHA256"));

        for (ThrowingCallable use : List.<ThrowingCallable>of(
                () -> CryptoUtil.hmac(DATA, key),
                () -> CryptoUtil.verifyHmac(valid, DATA, key),
                () -> CryptoUtil.requireValidHmac(valid, DATA, key))) {
            assertThatThrownBy(use)
                    .isInstanceOf(InvalidKeyException.class)
                    .hasMessageContaining("HMAC-SHA256")
                    .hasMessageContaining(algorithm)
                    .hasMessageContaining("new SecretKeySpec(");
        }
        assertThatThrownBy(() -> KeyStorageUtil.saveHmacKey(key, directory.resolve("key")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(algorithm);
        assertThatThrownBy(() ->
                        KeyStorageUtil.saveHmacKeyEncrypted(key, new Password("password"), directory.resolve("key")))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(algorithm);
        assertThat(directory).isEmptyDirectory();
    }

    /** Other ways to write HMAC-SHA256, and names that are not HMAC algorithms. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "HmacSHA256",
                "HMACSHA256",
                "HMAC-SHA256",
                "HMAC/SHA256",
                "HMAC-SHA2-256",
                "HmacWithSHA256",
                "SHA256HMAC",
                "HS256",
                "1.2.840.113549.2.9",
                "Hmac",
                "RAW",
                "Generic"
            })
    void otherNamesAreAccepted(String algorithm) throws Exception {
        SecretKey key = new SecretKeySpec(new byte[32], algorithm);
        byte[] expected = CryptoUtil.hmac(DATA, new SecretKeySpec(new byte[32], "HmacSHA256"));

        assertThat(CryptoUtil.hmac(DATA, key)).isEqualTo(expected);
        assertThat(CryptoUtil.verifyHmac(expected, DATA, key)).isTrue();
    }

    @Test
    void theKeyMustHaveAtLeast128Bits() throws Exception {
        SecretKey tooShort = new SecretKeySpec(new byte[15], "HmacSHA256");
        SecretKey shortest = new SecretKeySpec(new byte[16], "HmacSHA256");

        assertThatThrownBy(() -> HmacUtil.hmac(DATA, tooShort))
                .isInstanceOf(InvalidKeyException.class)
                .hasMessageContaining("at least 128 bits");
        assertThatThrownBy(() -> HmacUtil.verify(new byte[32], DATA, tooShort)).isInstanceOf(InvalidKeyException.class);
        assertThat(HmacUtil.verify(HmacUtil.hmac(DATA, shortest), DATA, shortest))
                .isTrue();
    }
}
