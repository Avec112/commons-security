package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shares;
import io.github.avec112.security.crypto.sign.SignatureUtil;
import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The old methods must work as before until they are removed, and tell that they will be. */
@SuppressWarnings("deprecation")
class DeprecatedMethodsTest {

    private static final String DATA = "data";

    @ParameterizedTest
    @ValueSource(
            strings = {"getShamirShares", "getShamirSecret", "signEd25519", "verifyEd25519", "signEcdsa", "verifyEcdsa"
            })
    void replacedFacadeMethodsAreDeprecated(String name) {
        assertThat(CryptoUtil.class.getDeclaredMethods())
                .filteredOn(method -> method.getName().equals(name))
                .isNotEmpty()
                .allMatch(method -> method.isAnnotationPresent(Deprecated.class));
    }

    @Test
    void randomStringIsDeprecated() {
        assertThat(RandomUtil.class.getDeclaredMethods())
                .filteredOn(method -> method.getName().equals("randomString"))
                .isNotEmpty()
                .allMatch(method -> method.isAnnotationPresent(Deprecated.class));
        assertThat(RandomUtil.randomString(32)).matches("[0-9a-f]{64}");
    }

    @Test
    void oldAndNewShamirMethodsCanBeCombined() {
        Secret secret = new Secret("Secret text");
        Shares oldShares = CryptoUtil.getShamirShares(secret, 3, 2);
        Shares newShares = CryptoUtil.splitSecret(secret, 3, 2);

        assertThat(CryptoUtil.combineShares(oldShares.get(0), oldShares.get(2))).isEqualTo(secret);
        assertThat(CryptoUtil.getShamirSecret(newShares.get(0), newShares.get(2)))
                .isEqualTo(secret);
    }

    @Test
    void ed25519Signatures() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateEd25519KeyPair();

        byte[] signature = CryptoUtil.signEd25519(DATA, keys.getPrivate());

        assertThat(SignatureUtil.verifyEd25519(signature, DATA, keys.getPublic()))
                .isTrue();
        assertThat(CryptoUtil.verifyEd25519(signature, DATA, keys.getPublic())).isTrue();
        assertThat(CryptoUtil.verifyEd25519(altered(signature), DATA, keys.getPublic()))
                .isFalse();
    }

    @Test
    void ecdsaSignatures() throws Exception {
        KeyPair keys = KeyGeneratorUtil.generateSecp384r1KeyPair();

        byte[] signature = CryptoUtil.signEcdsa(DATA, keys.getPrivate());

        assertThat(SignatureUtil.verifyEcdsa(signature, DATA, keys.getPublic())).isTrue();
        assertThat(CryptoUtil.verifyEcdsa(signature, DATA, keys.getPublic())).isTrue();
        assertThat(CryptoUtil.verifyEcdsa(altered(signature), DATA, keys.getPublic()))
                .isFalse();
    }

    private static byte[] altered(byte[] signature) {
        byte[] copy = Arrays.copyOf(signature, signature.length);
        copy[copy.length - 1] ^= 1;
        return copy;
    }
}
