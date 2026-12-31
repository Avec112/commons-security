package io.github.avec112.security.crypto.ecc;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import io.github.avec112.security.internal.EncryptedText;
import io.github.avec112.security.internal.FormatVersion;
import io.github.avec112.security.internal.Utf8;
import io.github.avec112.security.internal.Validate;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.crypto.params.ECKeyParameters;
import org.bouncycastle.crypto.params.ECNamedDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.util.PrivateKeyFactory;
import org.bouncycastle.crypto.util.PublicKeyFactory;

/**
 * ECIES (Elliptic Curve Integrated Encryption Scheme), implemented with HPKE (RFC 9180).
 *
 * <p>A new key is agreed for every message with ECDH, and the data is encrypted with AES-256-GCM, which also detects
 * altered data. The hash used by the key derivation (HKDF) follows the curve: SHA-256 for secp256r1, SHA-384 for
 * secp384r1 and SHA-512 for secp521r1.</p>
 *
 * <p>The text variant has the format {@code v1.<data>}, where the data is Base64 encoded. The byte variant has the
 * version as its first byte, followed by the same data. The data is the ephemeral public key and the encrypted text.
 * The version is part of the key derivation, so it cannot be altered unnoticed.</p>
 *
 * <p>A 256-bit ECC key provides the same security as a 3072-bit RSA key. Unlike RSA, there is no practical limit to
 * the size of the data.</p>
 *
 * <p>The encrypted data does not show who the sender is. Sign it as well if that matters. If the private key is
 * stolen, all data that has been encrypted for it can be read. The value of the private key must be available, so it
 * cannot be stored in hardware.</p>
 *
 * <p>Instances are immutable, so they can be reused and shared between threads.</p>
 *
 * <p><b>Example usage:</b></p>
 * <pre>{@code
 * KeyPair keyPair = KeyGeneratorUtil.generateEcKeyPair();
 *
 * CipherText cipherText = EciesCipher.withDefaults().encrypt(new PlainText("Secret message"), keyPair.getPublic());
 * PlainText plainText = EciesCipher.withDefaults().decrypt(cipherText, keyPair.getPrivate());
 * }</pre>
 */
public final class EciesCipher extends BouncyCastleProviderInitializer {

    private static final byte VERSION = 1;
    private static final String TEXT_HEADER = "v" + VERSION + ".";

    // HPKE parameters. Both sides must use the same values
    private static final byte[] INFO = ("commons-security ECIES v" + VERSION).getBytes(StandardCharsets.US_ASCII);

    private static final EciesCipher DEFAULTS = new EciesCipher(new byte[0]);

    private final byte[] associatedData;

    private EciesCipher(byte[] associatedData) {
        this.associatedData = associatedData;
    }

    /**
     * Returns the cipher.
     *
     * @return the cipher
     */
    public static EciesCipher withDefaults() {
        return DEFAULTS;
    }

    /**
     * Returns a copy that binds the encrypted data to the given context, such as a user id. The associated data is neither
     * encrypted nor stored, but decryption fails unless the same value is given.
     *
     * @param associatedData the context, or an empty array for none
     * @return a new cipher
     */
    public EciesCipher withAssociatedData(byte[] associatedData) {
        Validate.nonNull(associatedData, "associatedData");
        return new EciesCipher(associatedData.clone());
    }

    /**
     * Encrypts plain text with the recipient's public key.
     *
     * @param plainText the text to encrypt, can be empty
     * @param publicKey the recipient's EC public key (secp256r1, secp384r1, or secp521r1)
     * @return the encrypted data
     * @throws BadCipherConfigurationException if encryption fails, for example because of the key type
     */
    public CipherText encrypt(PlainText plainText, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, "plainText");

        byte[] data = seal(Utf8.encode(plainText.getValue()), publicKey);
        return new CipherText(TEXT_HEADER + EncodingUtil.base64Encode(data));
    }

    /**
     * Decrypts cipher text with the recipient's private key.
     *
     * @param cipherText the encrypted data
     * @param privateKey the recipient's EC private key
     * @return the decrypted text
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt, has an unknown version, or the key is wrong
     */
    public PlainText decrypt(CipherText cipherText, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, "cipherText");
        Validate.notBlankCipherText(cipherText.getValue());
        Validate.nonNull(privateKey, "privateKey");

        String value = cipherText.getValue().strip();
        if (!value.startsWith(TEXT_HEADER) || value.length() == TEXT_HEADER.length()) {
            throw FormatVersion.unknownCipherText(value, VERSION);
        }
        byte[] data = EncryptedText.decode(value.substring(TEXT_HEADER.length()));
        return new PlainText(Utf8.decrypted(open(data, privateKey)));
    }

    /**
     * Encrypts bytes with the recipient's public key.
     *
     * @param plaintext the data to encrypt
     * @param publicKey the recipient's EC public key (secp256r1, secp384r1, or secp521r1)
     * @return the encrypted data
     * @throws BadCipherConfigurationException if encryption fails, for example because of the key type
     */
    public byte[] encrypt(byte[] plaintext, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(plaintext, "plaintext");

        byte[] data = seal(plaintext, publicKey);
        return ByteBuffer.allocate(1 + data.length).put(VERSION).put(data).array();
    }

    /**
     * Decrypts bytes with the recipient's private key.
     *
     * @param ciphertext the encrypted data
     * @param privateKey the recipient's EC private key
     * @return the decrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key type
     * @throws BadCipherTextException if the data is corrupt, has an unknown version, or the key is wrong
     */
    public byte[] decryptToBytes(byte[] ciphertext, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(ciphertext, "ciphertext");
        Validate.nonNull(privateKey, "privateKey");

        if (ciphertext.length == 0 || ciphertext[0] != VERSION) {
            throw FormatVersion.unknownCipherText(ciphertext, VERSION);
        }
        return open(Arrays.copyOfRange(ciphertext, 1, ciphertext.length), privateKey);
    }

    private byte[] seal(byte[] plaintext, PublicKey publicKey) throws BadCipherConfigurationException {
        Validate.nonNull(publicKey, "publicKey");
        try {
            AsymmetricKeyParameter parsed = PublicKeyFactory.createKey(publicKey.getEncoded());
            HPKE hpke = hpkeFor(parsed, publicKey);
            byte[] point = ((ECPublicKeyParameters) parsed).getQ().getEncoded(false);
            byte[][] sealed =
                    hpke.seal(hpke.deserializePublicKey(point), INFO, associatedData, plaintext, null, null, null);
            byte[] encrypted = sealed[0];
            byte[] ephemeralKey = sealed[1];
            return ByteBuffer.allocate(ephemeralKey.length + encrypted.length)
                    .put(ephemeralKey)
                    .put(encrypted)
                    .array();
        } catch (IOException | InvalidCipherTextException | RuntimeException e) {
            throw new BadCipherConfigurationException("ECIES encryption failed", e);
        }
    }

    private byte[] open(byte[] data, PrivateKey privateKey)
            throws BadCipherConfigurationException, BadCipherTextException {
        HPKE hpke;
        AsymmetricCipherKeyPair keyPair;
        try {
            AsymmetricKeyParameter parsed = PrivateKeyFactory.createKey(privateKey.getEncoded());
            hpke = hpkeFor(parsed, privateKey);
            keyPair = hpke.deserializePrivateKey(hpke.serializePrivateKey(parsed), null);
        } catch (IOException | RuntimeException e) {
            throw new BadCipherConfigurationException("ECIES cipher configuration failed", e);
        }

        if (data.length < hpke.getEncSize()) {
            throw new BadCipherTextException("The cipher text is too short");
        }
        byte[] ephemeralKey = Arrays.copyOf(data, hpke.getEncSize());
        byte[] encrypted = Arrays.copyOfRange(data, hpke.getEncSize(), data.length);
        try {
            return hpke.open(ephemeralKey, keyPair, INFO, associatedData, encrypted, null, null, null);
        } catch (InvalidCipherTextException | RuntimeException e) {
            // BouncyCastle throws unchecked exceptions for an invalid ephemeral key
            throw new BadCipherTextException(
                    "Decryption failed due to corrupt cipher text, wrong key or wrong associated data", e);
        }
    }

    private static HPKE hpkeFor(AsymmetricKeyParameter parsed, Key key) {
        if (parsed instanceof ECKeyParameters
                && ((ECKeyParameters) parsed).getParameters() instanceof ECNamedDomainParameters) {
            ASN1ObjectIdentifier curve =
                    ((ECNamedDomainParameters) ((ECKeyParameters) parsed).getParameters()).getName();
            if (SECObjectIdentifiers.secp256r1.equals(curve)) {
                return hpke(HPKE.kem_P256_SHA256, HPKE.kdf_HKDF_SHA256);
            }
            if (SECObjectIdentifiers.secp384r1.equals(curve)) {
                return hpke(HPKE.kem_P384_SHA384, HPKE.kdf_HKDF_SHA384);
            }
            if (SECObjectIdentifiers.secp521r1.equals(curve)) {
                return hpke(HPKE.kem_P521_SHA512, HPKE.kdf_HKDF_SHA512);
            }
        }
        throw new IllegalArgumentException(
                "Key must be an EC key on secp256r1, secp384r1 or secp521r1, but was: " + key.getAlgorithm());
    }

    private static HPKE hpke(short kem, short kdf) {
        return new HPKE(HPKE.mode_base, kem, kdf, HPKE.aead_AES_GCM256);
    }
}
