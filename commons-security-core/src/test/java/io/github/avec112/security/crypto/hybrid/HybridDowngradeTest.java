package io.github.avec112.security.crypto.hybrid;

import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.aes.EncryptionMode;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import java.nio.ByteBuffer;
import java.security.KeyPair;
import java.util.Arrays;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * GCM encrypts with CTR internally. Without protection, an attacker can therefore relabel a GCM result as CTR, drop the
 * authentication tag and alter the text without knowing any key.
 */
class HybridDowngradeTest {

    private static final int GCM_IV_LENGTH = 12;
    private static final int SALT_LENGTH = 16;
    private static final int GCM_TAG_LENGTH = 16;

    private KeyPair keyPair;
    private HybridEncryptionResult tampered;

    @BeforeEach
    void setUp() throws Exception {
        keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();
        tampered = relabelAsCtrAndAlter(CryptoUtil.hybridEncrypt(new PlainText("pay 100 to bob"), keyPair.getPublic()));
    }

    @Test
    void facadeRejectsGcmResultRelabelledAsCtr() {
        assertThrows(BadCipherTextException.class, () -> CryptoUtil.hybridDecrypt(tampered, keyPair.getPrivate()));
    }

    @Test
    @SuppressWarnings("deprecation")
    void decryptBuilderRejectsGcmResultRelabelledAsCtr() {
        DecryptBuilder builder = DecryptBuilder.decryptionBuilder()
                .key(keyPair.getPrivate())
                .cipherText(tampered.getCipherText())
                .encryptedKey(tampered.getEncryptedKey())
                .withMode(tampered.getAesEncryptionMode())
                .withKeySize(tampered.getAesKeySize());

        assertThrows(BadCipherTextException.class, builder::build);
    }

    private static HybridEncryptionResult relabelAsCtrAndAlter(HybridEncryptionResult gcm) {
        byte[] input = EncodingUtil.base64Decode(gcm.getCipherText().getValue());
        byte[] text = Arrays.copyOfRange(input, GCM_IV_LENGTH + SALT_LENGTH, input.length - GCM_TAG_LENGTH);
        text[4] ^= '1' ^ '9';
        byte[] output = ByteBuffer.allocate(GCM_IV_LENGTH + Integer.BYTES + SALT_LENGTH + text.length)
                .put(input, 0, GCM_IV_LENGTH)
                .putInt(2) // the counter GCM starts encrypting with
                .put(input, GCM_IV_LENGTH, SALT_LENGTH)
                .put(text)
                .array();
        return new HybridEncryptionResult(
                new CipherText(EncodingUtil.base64Encode(output)),
                gcm.getEncryptedKey(),
                EncryptionMode.CTR,
                gcm.getAesKeySize());
    }
}
