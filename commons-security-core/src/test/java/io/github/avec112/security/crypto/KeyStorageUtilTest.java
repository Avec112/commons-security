package io.github.avec112.security.crypto;

import static org.junit.jupiter.api.Assertions.*;

import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.random.RandomUtil;
import io.github.avec112.security.crypto.rsa.RsaKeySize;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Unit tests for the {@code KeyStorageUtil} class.
 * Tests cover storage, loading, and format conversion of cryptographic keys.
 */
@Execution(ExecutionMode.CONCURRENT)
class KeyStorageUtilTest extends BouncyCastleProviderInitializer {

    @TempDir
    Path tempDir;

    // ========== RSA Key Storage Tests ==========

    @Test
    void saveAndLoadPrivateKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);
        Path keyPath = tempDir.resolve("private_key.pem");

        // Act
        KeyStorageUtil.savePrivateKey(keyPair.getPrivate(), keyPath);
        PrivateKey loadedKey = KeyStorageUtil.loadPrivateKey(keyPath, KeyAlgorithm.RSA);

        // Assert
        assertNotNull(loadedKey);
        assertEquals(keyPair.getPrivate().getAlgorithm(), loadedKey.getAlgorithm());
        assertArrayEquals(keyPair.getPrivate().getEncoded(), loadedKey.getEncoded());
    }

    @Test
    void saveAndLoadPublicKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);
        Path keyPath = tempDir.resolve("public_key.pem");

        // Act
        KeyStorageUtil.savePublicKey(keyPair.getPublic(), keyPath);
        PublicKey loadedKey = KeyStorageUtil.loadPublicKey(keyPath, KeyAlgorithm.RSA);

        // Assert
        assertNotNull(loadedKey);
        assertEquals(keyPair.getPublic().getAlgorithm(), loadedKey.getAlgorithm());
        assertArrayEquals(keyPair.getPublic().getEncoded(), loadedKey.getEncoded());
    }

    @Test
    void savePrivateKeyCreatesPemFormat() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);
        Path keyPath = tempDir.resolve("private_key.pem");

        // Act
        KeyStorageUtil.savePrivateKey(keyPair.getPrivate(), keyPath);
        String content = Files.readString(keyPath);

        // Assert
        assertTrue(content.contains("-----BEGIN PRIVATE KEY-----"));
        assertTrue(content.contains("-----END PRIVATE KEY-----"));
    }

    @Test
    void savePublicKeyCreatesPemFormat() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);
        Path keyPath = tempDir.resolve("public_key.pem");

        // Act
        KeyStorageUtil.savePublicKey(keyPair.getPublic(), keyPath);
        String content = Files.readString(keyPath);

        // Assert
        assertTrue(content.contains("-----BEGIN PUBLIC KEY-----"));
        assertTrue(content.contains("-----END PUBLIC KEY-----"));
    }

    // ========== EC Key Storage Tests ==========

    @Test
    void saveAndLoadEcPrivateKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();
        Path keyPath = tempDir.resolve("ec_private_key.pem");

        // Act
        KeyStorageUtil.savePrivateKey(keyPair.getPrivate(), keyPath);
        PrivateKey loadedKey = KeyStorageUtil.loadPrivateKey(keyPath, KeyAlgorithm.EC);

        // Assert
        assertNotNull(loadedKey);
        assertEquals("EC", loadedKey.getAlgorithm());
        assertArrayEquals(keyPair.getPrivate().getEncoded(), loadedKey.getEncoded());
    }

    @Test
    void saveAndLoadEcPublicKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();
        Path keyPath = tempDir.resolve("ec_public_key.pem");

        // Act
        KeyStorageUtil.savePublicKey(keyPair.getPublic(), keyPath);
        PublicKey loadedKey = KeyStorageUtil.loadPublicKey(keyPath, KeyAlgorithm.EC);

        // Assert
        assertNotNull(loadedKey);
        assertEquals("EC", loadedKey.getAlgorithm());
        assertArrayEquals(keyPair.getPublic().getEncoded(), loadedKey.getEncoded());
    }

    // ========== Ed25519 Key Storage Tests ==========

    @Test
    void saveAndLoadEd25519PrivateKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateEd25519KeyPair();
        Path keyPath = tempDir.resolve("ed25519_private_key.pem");

        // Act
        KeyStorageUtil.savePrivateKey(keyPair.getPrivate(), keyPath);
        PrivateKey loadedKey = KeyStorageUtil.loadPrivateKey(keyPath, KeyAlgorithm.ED25519);

        // Assert
        assertNotNull(loadedKey);
        assertEquals("Ed25519", loadedKey.getAlgorithm());
        assertEquals(keyPair.getPrivate(), loadedKey); // the encoding is different, since the public key is not stored
    }

    @Test
    void saveAndLoadEd25519PublicKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateEd25519KeyPair();
        Path keyPath = tempDir.resolve("ed25519_public_key.pem");

        // Act
        KeyStorageUtil.savePublicKey(keyPair.getPublic(), keyPath);
        PublicKey loadedKey = KeyStorageUtil.loadPublicKey(keyPath, KeyAlgorithm.ED25519);

        // Assert
        assertNotNull(loadedKey);
        assertEquals("Ed25519", loadedKey.getAlgorithm());
        assertArrayEquals(keyPair.getPublic().getEncoded(), loadedKey.getEncoded());
    }

    // ========== AES Key Storage Tests ==========

    @Test
    void saveAndLoadAesKey() throws Exception {
        // Arrange
        SecretKey secretKey = KeyGeneratorUtil.generateAesKey(AesKeySize.BIT_256);
        Path keyPath = tempDir.resolve("aes_key.txt");

        // Act
        KeyStorageUtil.saveAesKey(secretKey, keyPath);
        SecretKey loadedKey = KeyStorageUtil.loadAesKey(keyPath);

        // Assert
        assertNotNull(loadedKey);
        assertEquals("AES", loadedKey.getAlgorithm());
        assertArrayEquals(secretKey.getEncoded(), loadedKey.getEncoded());
    }

    @Test
    void saveAndLoadAesKeyEncrypted() throws Exception {
        // Arrange
        SecretKey secretKey = KeyGeneratorUtil.generateAesKey(AesKeySize.BIT_256);
        Password password = new Password("StrongPassword123!");
        Path keyPath = tempDir.resolve("aes_key_encrypted.txt");

        // Act
        KeyStorageUtil.saveAesKeyEncrypted(secretKey, password, keyPath);
        SecretKey loadedKey = KeyStorageUtil.loadAesKeyEncrypted(keyPath, password);

        // Assert
        assertNotNull(loadedKey);
        assertEquals("AES", loadedKey.getAlgorithm());
        assertArrayEquals(secretKey.getEncoded(), loadedKey.getEncoded());
    }

    @Test
    void loadAesKeyEncryptedWithWrongPasswordThrowsException() throws Exception {
        // Arrange
        SecretKey secretKey = KeyGeneratorUtil.generateAesKey(AesKeySize.BIT_256);
        Password correctPassword = new Password("CorrectPassword123!");
        Password wrongPassword = new Password("WrongPassword456!");
        Path keyPath = tempDir.resolve("aes_key_encrypted.txt");
        KeyStorageUtil.saveAesKeyEncrypted(secretKey, correctPassword, keyPath);

        // Act & Assert
        assertThrows(Exception.class, () -> KeyStorageUtil.loadAesKeyEncrypted(keyPath, wrongPassword));
    }

    /** Otherwise the text of the file becomes the key, and anyone who can read the file knows it. */
    @Test
    void encryptedSecretKeyIsNotLoadedAsUnencrypted() throws Exception {
        Path file = tempDir.resolve("hmac.key");
        KeyStorageUtil.saveHmacKeyEncrypted(KeyGeneratorUtil.generateHmacKey(), new Password("password"), file);

        assertThrows(IOException.class, () -> KeyStorageUtil.loadHmacKey(file));
        assertThrows(IOException.class, () -> KeyStorageUtil.loadAesKey(file));
    }

    @Test
    void pemFileIsNotLoadedAsSecretKey() throws Exception {
        Path file = tempDir.resolve("public.pem");
        KeyStorageUtil.savePublicKey(KeyGeneratorUtil.generateEd25519KeyPair().getPublic(), file);

        assertThrows(IOException.class, () -> KeyStorageUtil.loadHmacKey(file));
        assertThrows(IOException.class, () -> KeyStorageUtil.loadAesKey(file));
    }

    /** A damaged key must not replace one that works. */
    @ParameterizedTest
    @ValueSource(ints = {1, 5, 15, 17, 31, 33, 64})
    void invalidAesKeyIsNotSaved(int length) throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        SecretKey invalid = new SecretKeySpec(new byte[length], "AES");
        Password password = new Password("password");
        Path file = tempDir.resolve("aes.key");
        KeyStorageUtil.saveAesKey(key, file);

        assertThrows(IllegalArgumentException.class, () -> KeyStorageUtil.saveAesKey(invalid, file));
        assertThrows(IllegalArgumentException.class, () -> KeyStorageUtil.saveAesKeyEncrypted(invalid, password, file));

        assertEquals(key, KeyStorageUtil.loadAesKey(file));
    }

    @ParameterizedTest
    @EnumSource(AesKeySize.class)
    void allAesKeySizesCanBeSaved(AesKeySize keySize) throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey(keySize);
        Password password = new Password("password");
        Path plain = tempDir.resolve("plain.key");
        Path encrypted = tempDir.resolve("encrypted.key");

        KeyStorageUtil.saveAesKey(key, plain);
        KeyStorageUtil.saveAesKeyEncrypted(key, password, encrypted);

        assertEquals(key, KeyStorageUtil.loadAesKey(plain));
        assertEquals(key, KeyStorageUtil.loadAesKeyEncrypted(encrypted, password));
    }

    /** 0.10.0 could save such keys and encrypt streams with them, so they must remain readable. */
    @Test
    void existingAesKeyWithInvalidLengthCanBeLoaded() throws Exception {
        Path file = Files.writeString(tempDir.resolve("aes.key"), "AQIDBAU=");

        assertArrayEquals(
                new byte[] {1, 2, 3, 4, 5}, KeyStorageUtil.loadAesKey(file).getEncoded());
    }

    /** HMAC keys can have any length, unlike AES keys. */
    @ParameterizedTest
    @ValueSource(ints = {20, 33, 64})
    void hmacKeyOfAnyLengthCanBeSaved(int length) throws Exception {
        SecretKey key = new SecretKeySpec(RandomUtil.randomBytes(length), "HmacSHA256");
        Password password = new Password("password");
        Path plain = tempDir.resolve("plain.key");
        Path encrypted = tempDir.resolve("encrypted.key");

        KeyStorageUtil.saveHmacKey(key, plain);
        KeyStorageUtil.saveHmacKeyEncrypted(key, password, encrypted);

        assertEquals(key, KeyStorageUtil.loadHmacKey(plain));
        assertEquals(key, KeyStorageUtil.loadHmacKeyEncrypted(encrypted, password));
    }

    // ========== PEM Format Conversion Tests ==========

    @Test
    void toPemFormatCreatesCorrectStructure() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);
        byte[] keyBytes = keyPair.getPublic().getEncoded();

        // Act
        String pem = KeyStorageUtil.toPemFormat(keyBytes, "PUBLIC KEY");

        // Assert
        assertTrue(pem.startsWith("-----BEGIN PUBLIC KEY-----\n"));
        assertTrue(pem.endsWith("-----END PUBLIC KEY-----\n"));
        assertTrue(pem.contains("\n"));

        // Verify 64-character line wrapping (excluding headers/footers)
        String[] lines = pem.split("\n");
        for (int i = 1; i < lines.length - 1; i++) {
            assertTrue(lines[i].length() <= 64, "Line " + i + " exceeds 64 characters: " + lines[i].length());
        }
    }

    @Test
    void fromPemFormatExtractsCorrectBytes() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);
        byte[] originalBytes = keyPair.getPublic().getEncoded();
        String pem = KeyStorageUtil.toPemFormat(originalBytes, "PUBLIC KEY");

        // Act
        byte[] extractedBytes = KeyStorageUtil.fromPemFormat(pem);

        // Assert
        assertArrayEquals(originalBytes, extractedBytes);
    }

    @Test
    void toPemAndFromPemAreReversible() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);
        byte[] originalBytes = keyPair.getPrivate().getEncoded();

        // Act
        String pem = KeyStorageUtil.toPemFormat(originalBytes, "PRIVATE KEY");
        byte[] extractedBytes = KeyStorageUtil.fromPemFormat(pem);

        // Assert
        assertArrayEquals(originalBytes, extractedBytes);
    }

    // ========== Base64 Export/Import Tests ==========

    @Test
    void exportAndImportPublicKeyAsBase64() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);

        // Act
        String base64Key = KeyStorageUtil.exportPublicKeyAsBase64(keyPair.getPublic());
        PublicKey importedKey = KeyStorageUtil.importPublicKeyFromBase64(base64Key, KeyAlgorithm.RSA);

        // Assert
        assertNotNull(importedKey);
        assertEquals(keyPair.getPublic().getAlgorithm(), importedKey.getAlgorithm());
        assertArrayEquals(keyPair.getPublic().getEncoded(), importedKey.getEncoded());
    }

    @Test
    void exportAndImportEcPublicKeyAsBase64() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();

        // Act
        String base64Key = KeyStorageUtil.exportPublicKeyAsBase64(keyPair.getPublic());
        PublicKey importedKey = KeyStorageUtil.importPublicKeyFromBase64(base64Key, KeyAlgorithm.EC);

        // Assert
        assertNotNull(importedKey);
        assertEquals("EC", importedKey.getAlgorithm());
        assertArrayEquals(keyPair.getPublic().getEncoded(), importedKey.getEncoded());
    }

    @Test
    void exportAndImportEd25519PublicKeyAsBase64() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateEd25519KeyPair();

        // Act
        String base64Key = KeyStorageUtil.exportPublicKeyAsBase64(keyPair.getPublic());
        PublicKey importedKey = KeyStorageUtil.importPublicKeyFromBase64(base64Key, KeyAlgorithm.ED25519);

        // Assert
        assertNotNull(importedKey);
        assertEquals("Ed25519", importedKey.getAlgorithm());
        assertArrayEquals(keyPair.getPublic().getEncoded(), importedKey.getEncoded());
    }

    // ========== Key Validation Tests ==========

    @Test
    void isRsaKeySufficientReturnsTrueForValidKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_3072);

        // Act
        boolean isSufficient = KeyStorageUtil.isRsaKeySufficient(keyPair, 2048);

        // Assert
        assertTrue(isSufficient);
    }

    @Test
    void isRsaKeySufficientReturnsFalseForWeakKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);

        // Act
        boolean isSufficient = KeyStorageUtil.isRsaKeySufficient(keyPair, 3072);

        // Assert
        assertFalse(isSufficient);
    }

    @Test
    void isRsaKeySufficientReturnsFalseForNonRsaKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();

        // Act
        boolean isSufficient = KeyStorageUtil.isRsaKeySufficient(keyPair, 2048);

        // Assert
        assertFalse(isSufficient);
    }

    // ========== Key Metadata Tests ==========

    @Test
    void getKeyMetadataForRsaKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.BIT_2048);

        // Act
        KeyStorageUtil.KeyMetadata metadata = KeyStorageUtil.getKeyMetadata(keyPair);

        // Assert
        assertNotNull(metadata);
        assertEquals("RSA", metadata.getAlgorithm());
        assertEquals(2048, metadata.getKeySize());
        assertEquals("PKCS#8", metadata.getFormat());
    }

    @Test
    void getKeyMetadataForEcKey() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateSecp256r1KeyPair();

        // Act
        KeyStorageUtil.KeyMetadata metadata = KeyStorageUtil.getKeyMetadata(keyPair);

        // Assert
        assertNotNull(metadata);
        assertEquals("EC", metadata.getAlgorithm());
        assertTrue(metadata.getKeySize() > 0);
        assertEquals("PKCS#8", metadata.getFormat());
    }

    @Test
    void sizeOfPostQuantumKeysIsUnknown() throws Exception {
        KeyPair encryption = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair();
        KeyPair signing = KeyGeneratorUtil.generatePostQuantumSigningKeyPair();

        assertEquals(-1, KeyStorageUtil.getKeyMetadata(encryption).getKeySize());
        assertEquals(-1, KeyStorageUtil.getKeyMetadata(signing).getKeySize());
    }

    @Test
    void postQuantumKeyForAnotherAlgorithmIsRejected() throws Exception {
        PublicKey key = KeyGeneratorUtil.generatePostQuantumEncryptionKeyPair().getPublic();
        String base64 = KeyStorageUtil.exportPublicKeyAsBase64(key);

        assertEquals(key, KeyStorageUtil.importPublicKeyFromBase64(base64, KeyAlgorithm.X_WING));
        for (KeyAlgorithm other : new KeyAlgorithm[] {KeyAlgorithm.ED25519, KeyAlgorithm.ML_DSA_65_ED25519}) {
            assertThrows(GeneralSecurityException.class, () -> KeyStorageUtil.importPublicKeyFromBase64(base64, other));
        }
    }

    @Test
    void getKeyMetadataForEd25519Key() throws Exception {
        // Arrange
        KeyPair keyPair = KeyGeneratorUtil.generateEd25519KeyPair();

        // Act
        KeyStorageUtil.KeyMetadata metadata = KeyStorageUtil.getKeyMetadata(keyPair);

        // Assert
        assertNotNull(metadata);
        assertEquals("Ed25519", metadata.getAlgorithm());
        assertEquals(256, metadata.getKeySize());
        assertEquals("PKCS#8", metadata.getFormat());
    }

    // ========== Error Handling Tests ==========

    @Test
    void loadPrivateKeyFromNonExistentFileThrowsException() {
        // Arrange
        Path nonExistentPath = tempDir.resolve("non_existent_key.pem");

        // Act & Assert
        assertThrows(Exception.class, () -> KeyStorageUtil.loadPrivateKey(nonExistentPath, KeyAlgorithm.RSA));
    }

    @Test
    void loadPublicKeyFromNonExistentFileThrowsException() {
        // Arrange
        Path nonExistentPath = tempDir.resolve("non_existent_key.pem");

        // Act & Assert
        assertThrows(Exception.class, () -> KeyStorageUtil.loadPublicKey(nonExistentPath, KeyAlgorithm.RSA));
    }

    /** The checked exceptions are the documented ones, so that a damaged file can be handled. */
    @ParameterizedTest
    @ValueSource(strings = {"", " \n", "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n"})
    void emptyAsymmetricKeyFileGivesTheDocumentedException(String content) throws Exception {
        Path file = Files.writeString(tempDir.resolve("empty"), content);
        Password password = new Password("password");

        assertThrows(GeneralSecurityException.class, () -> KeyStorageUtil.loadPrivateKey(file));
        assertThrows(GeneralSecurityException.class, () -> KeyStorageUtil.loadPublicKey(file));
        assertThrows(BadCipherTextException.class, () -> KeyStorageUtil.loadPrivateKeyEncrypted(file, password));
        for (KeyAlgorithm algorithm : KeyAlgorithm.values()) {
            assertThrows(GeneralSecurityException.class, () -> KeyStorageUtil.loadPrivateKey(file, algorithm));
            assertThrows(GeneralSecurityException.class, () -> KeyStorageUtil.loadPublicKey(file, algorithm));
            assertThrows(
                    BadCipherTextException.class,
                    () -> KeyStorageUtil.loadPrivateKeyEncrypted(file, password, algorithm));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " \n"})
    void emptySecretKeyFileGivesTheDocumentedException(String content) throws Exception {
        Path file = Files.writeString(tempDir.resolve("empty"), content);
        Password password = new Password("password");

        assertThrows(IOException.class, () -> KeyStorageUtil.loadAesKey(file));
        assertThrows(IOException.class, () -> KeyStorageUtil.loadHmacKey(file));
        assertThrows(BadCipherTextException.class, () -> KeyStorageUtil.loadAesKeyEncrypted(file, password));
        assertThrows(BadCipherTextException.class, () -> KeyStorageUtil.loadHmacKeyEncrypted(file, password));
    }

    /** If the decoder skipped a character, the file would give another key. */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "!!!!",
                "AAAAAAAAAAAAAAAA!AAAAAA==",
                "AAAAAAAAAAAAAAAAAAAAAA",
                "AAAAAAAAAAAAAAAAAAAAAA==AAAA",
                "AAAAAAAAAAAAAAAAAAAAAA==\0"
            })
    void damagedSecretKeyFileGivesTheDocumentedException(String content) throws Exception {
        Path file = Files.writeString(tempDir.resolve("damaged"), content);

        assertThrows(IOException.class, () -> KeyStorageUtil.loadAesKey(file));
        assertThrows(IOException.class, () -> KeyStorageUtil.loadHmacKey(file));
    }

    @ParameterizedTest
    @ValueSource(strings = {"not a key", "AAAAAAAAAAAAAAAA!AAAAAA=="})
    void encryptedTextThatIsNotASecretKeyGivesTheDocumentedException(String text) throws Exception {
        Password password = new Password("password");
        String encrypted = CryptoUtil.aesEncrypt(new PlainText(text), password).getValue();
        Path file = Files.writeString(tempDir.resolve("text"), encrypted);

        assertThrows(BadCipherTextException.class, () -> KeyStorageUtil.loadAesKeyEncrypted(file, password));
        assertThrows(BadCipherTextException.class, () -> KeyStorageUtil.loadHmacKeyEncrypted(file, password));
    }

    @Test
    void importPublicKeyFromInvalidBase64ThrowsException() throws Exception {
        PublicKey key = KeyGeneratorUtil.generateEcKeyPair().getPublic();
        String damaged = "!" + KeyStorageUtil.exportPublicKeyAsBase64(key);

        assertThrows(InvalidKeySpecException.class, () -> KeyStorageUtil.importPublicKeyFromBase64(damaged));
        assertThrows(
                InvalidKeySpecException.class,
                () -> KeyStorageUtil.importPublicKeyFromBase64(damaged, KeyAlgorithm.EC));
    }
}
