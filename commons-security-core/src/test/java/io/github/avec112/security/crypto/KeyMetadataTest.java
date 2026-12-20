package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.OptionalInt;
import org.junit.jupiter.api.Test;

class KeyMetadataTest {

    @Test
    void rsaKeys() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();

        for (var key : new java.security.Key[] {keyPair.getPublic(), keyPair.getPrivate()}) {
            KeyStorageUtil.KeyMetadata metadata = KeyStorageUtil.getKeyMetadata(key);
            assertThat(metadata.getAlgorithm()).isEqualTo(KeyAlgorithm.RSA);
            assertThat(metadata.getKeySize()).isEqualTo(OptionalInt.of(2048));
        }
    }

    /** A public key from someone else can be checked before signatures are verified with it. */
    @Test
    void publicKeyFromAFile() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateSecp384r1KeyPair();
        var publicKey = KeyStorageUtil.publicKeyFromPem(KeyStorageUtil.publicKeyToPem(keyPair.getPublic()));

        KeyStorageUtil.KeyMetadata metadata = KeyStorageUtil.getKeyMetadata(publicKey);

        assertThat(metadata.getAlgorithm()).isEqualTo(KeyAlgorithm.EC);
        assertThat(metadata.getKeySize()).isEqualTo(OptionalInt.of(384));
    }

    @Test
    void ed25519KeysFromBouncyCastleAndTheJdk() throws Exception {
        KeyPair fromLibrary = KeyGeneratorUtil.generateEd25519KeyPair();
        KeyPair fromJdk = KeyPairGenerator.getInstance("Ed25519", "SunEC").generateKeyPair();

        for (var key : new java.security.Key[] {fromLibrary.getPublic(), fromJdk.getPublic(), fromJdk.getPrivate()}) {
            KeyStorageUtil.KeyMetadata metadata = KeyStorageUtil.getKeyMetadata(key);
            assertThat(metadata.getAlgorithm()).isEqualTo(KeyAlgorithm.ED25519);
            assertThat(metadata.getKeySize()).isEqualTo(OptionalInt.of(256));
        }
    }

    @Test
    void ed448IsNotEd25519() throws Exception {
        KeyPair keyPair = KeyPairGenerator.getInstance("Ed448", "SunEC").generateKeyPair();

        assertThatThrownBy(() -> KeyStorageUtil.getKeyMetadata(keyPair.getPublic()))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void sizeOfPostQuantumKeysIsEmpty() throws Exception {
        KeyPair encryption = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
        KeyPair signing = KeyGeneratorUtil.generatePostQuantumSigningKeyPair();

        assertThat(KeyStorageUtil.getKeyMetadata(encryption.getPublic()))
                .isEqualTo(KeyStorageUtil.getKeyMetadata(encryption.getPrivate()));
        assertThat(KeyStorageUtil.getKeyMetadata(encryption.getPublic()).getAlgorithm())
                .isEqualTo(KeyAlgorithm.X_WING);
        assertThat(KeyStorageUtil.getKeyMetadata(signing.getPrivate()).getAlgorithm())
                .isEqualTo(KeyAlgorithm.ML_DSA_65_ED25519);
        assertThat(KeyStorageUtil.getKeyMetadata(signing.getPublic()).getKeySize())
                .isEmpty();
    }

    @Test
    void secretKeysAreRejected() {
        assertThatThrownBy(() -> KeyStorageUtil.getKeyMetadata(KeyGeneratorUtil.generateHmacKey()))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> KeyStorageUtil.getKeyMetadata(null)).isInstanceOf(NullPointerException.class);
    }
}
