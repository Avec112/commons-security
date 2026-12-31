package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;
import io.github.avec112.security.internal.AesUtil;
import io.github.avec112.security.internal.EncryptedText;
import io.github.avec112.security.internal.FormatVersion;
import io.github.avec112.security.internal.TemporaryFile;
import io.github.avec112.security.internal.Utf8;
import io.github.avec112.security.internal.Validate;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.util.Arrays;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.apache.commons.lang3.ArrayUtils;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/**
 * Encryption with AES-GCM and either a password or an AES key. With a password, the key is derived with PBKDF2.
 *
 * <p>With a password, the cipher text has the format {@code v1.<key size>.<data>}, where the data is the Base64 encoded salt, IV and
 * encrypted text. The header is authenticated, so it cannot be altered unnoticed. Version 1 means AES-GCM and PBKDF2
 * with HMAC-SHA256 and 600,000 iterations. The byte variant has the same data, after one byte with the version and one
 * with the key size in bytes.</p>
 *
 * <p>With an AES key, the format is {@code v1.key.<data>}, where the data is the IV and encrypted text. In the byte
 * variant, the key size is 0.</p>
 *
 * <p>With a {@link KeyRing}, the format is {@code v1.keyid.<id>.<data>}. In the byte variant, the key size is 1, followed by
 * the length of the id in one byte, and the id. The id is authenticated.</p>
 *
 * <p>Streams have version 2 of the byte format: the version, the key size (0 with an AES key), a 16 byte salt, and chunks
 * of 64 KiB, each with a 16 byte tag. The key for the stream is derived from the salt and the password with PBKDF2, or
 * the AES key with HKDF and HMAC-SHA256. With a key ring, the key size is 1, and the length of the id and the id come
 * before the salt.</p>
 *
 * <p>Instances are immutable and only hold settings, so they can be reused and shared between threads.</p>
 *
 * <pre>{@code
 * AesCipher cipher = AesCipher.withDefaults();
 * CipherText cipherText = cipher.encrypt(new PlainText("Secret text"), password);
 * PlainText plainText = cipher.decrypt(cipherText, password);
 * }</pre>
 */
public final class AesCipher {

    private static final String TEMPORARY_PREFIX = ".aes";
    private static final byte VERSION = 1;
    private static final int BYTES_HEADER_LENGTH = 2; // version and key size
    private static final int SALT_LENGTH_BYTE = 16;

    private static final byte STREAM_VERSION = 2;
    private static final byte[] STREAM_INFO =
            ("commons-security AES stream v" + STREAM_VERSION).getBytes(StandardCharsets.US_ASCII);

    // Used instead of the key size when the key is given
    private static final String KEY_TEXT_HEADER = "v" + VERSION + ".key.";
    private static final byte KEY_MARKER = 0;

    // The same for a key ring. The key id follows
    private static final String KEY_ID_TEXT_HEADER = "v" + VERSION + ".keyid.";
    private static final byte KEY_ID_MARKER = 1;

    private static final AesCipher DEFAULTS = new AesCipher(AesKeySize.BIT_256, new byte[0]);

    private final AesKeySize aesKeySize;
    private final byte[] associatedData;

    private AesCipher(AesKeySize aesKeySize, byte[] associatedData) {
        this.aesKeySize = aesKeySize;
        this.associatedData = associatedData;
    }

    /**
     * Returns a cipher that uses a 256-bit key.
     *
     * @return the cipher
     */
    public static AesCipher withDefaults() {
        return DEFAULTS;
    }

    /**
     * Returns a copy that encrypts with the given key size, when used with a password. Decryption uses the key size in the
     * cipher text. An AES key has its own size.
     *
     * @param aesKeySize the AES key size
     * @return a new cipher
     */
    public AesCipher withKeySize(AesKeySize aesKeySize) {
        Validate.nonNull(aesKeySize, "aesKeySize");
        return new AesCipher(aesKeySize, associatedData);
    }

    /**
     * Returns a copy that binds the encrypted data to the given context, such as a user id. The associated data is neither
     * encrypted nor stored, but decryption fails unless the same value is given.
     *
     * @param associatedData the context, or an empty array for none
     * @return a new cipher
     */
    public AesCipher withAssociatedData(byte[] associatedData) {
        Validate.nonNull(associatedData, "associatedData");
        return new AesCipher(aesKeySize, associatedData.clone());
    }

    /**
     * Encrypts the plain text.
     *
     * @param plainText the text to encrypt, can be empty
     * @param password  the password the key is derived from, cannot be blank
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public CipherText encrypt(PlainText plainText, Password password) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, "plainText");
        requirePassword(password);

        byte[] data = seal(Utf8.encode(plainText.getValue()), password);
        return new CipherText(textHeader(aesKeySize) + EncodingUtil.base64Encode(data));
    }

    /**
     * Decrypts the cipher text.
     *
     * @param cipherText the encrypted data
     * @param password   the password used for encryption
     * @return the decrypted text
     * @throws BadCipherTextException if the data is corrupt or altered, or the password is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public PlainText decrypt(CipherText cipherText, Password password)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, "cipherText");
        Validate.notBlankCipherText(cipherText.getValue());
        requirePassword(password);

        String value = cipherText.getValue().strip();
        for (AesKeySize keySize : AesKeySize.values()) {
            String header = textHeader(keySize);
            if (value.startsWith(header) && value.length() > header.length()) {
                byte[] data = EncryptedText.decode(value.substring(header.length()));
                return new PlainText(Utf8.decrypted(open(data, password, keySize)));
            }
        }
        throw FormatVersion.unknownCipherText(value, VERSION);
    }

    /**
     * Encrypts bytes. All the data is kept in memory.
     *
     * @param data     the data to encrypt
     * @param password the password the key is derived from, cannot be blank
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public byte[] encrypt(byte[] data, Password password) throws BadCipherConfigurationException {
        Validate.nonNull(data, "data");
        requirePassword(password);

        byte[] encrypted = seal(data, password);
        return ByteBuffer.allocate(BYTES_HEADER_LENGTH + encrypted.length)
                .put(VERSION)
                .put(keySizeInBytes(aesKeySize))
                .put(encrypted)
                .array();
    }

    /**
     * Decrypts bytes created by {@link #encrypt(byte[], Password)}.
     *
     * @param data     the encrypted data
     * @param password the password used for encryption
     * @return the decrypted data
     * @throws BadCipherTextException if the data is corrupt or altered, or the password is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public byte[] decryptToBytes(byte[] data, Password password)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(data, "data");
        requirePassword(password);

        if (data.length >= BYTES_HEADER_LENGTH && data[0] == VERSION) {
            for (AesKeySize keySize : AesKeySize.values()) {
                if (data[1] == keySizeInBytes(keySize)) {
                    return open(Arrays.copyOfRange(data, BYTES_HEADER_LENGTH, data.length), password, keySize);
                }
            }
        }
        throw FormatVersion.unknownCipherText(data, STREAM_VERSION);
    }

    /**
     * Encrypts the plain text with an AES key. The IV is random, so one key can encrypt at most 2^32 texts and byte arrays
     * in total, counted over every program that uses it. Replace it with a {@link KeyRing} before that. Streams and files
     * do not count, since each gets its own key.
     *
     * @param plainText the text to encrypt, can be empty
     * @param key       the AES key
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public CipherText encrypt(PlainText plainText, SecretKey key) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, "plainText");
        requireAesKey(key);

        byte[] data = Utf8.encode(plainText.getValue());
        return new CipherText(KEY_TEXT_HEADER
                + EncodingUtil.base64Encode(AesUtil.encrypt(data, key, authenticated(KEY_TEXT_HEADER))));
    }

    /**
     * Decrypts cipher text created by {@link #encrypt(PlainText, SecretKey)}.
     *
     * @param cipherText the encrypted data
     * @param key        the AES key used for encryption
     * @return the decrypted text
     * @throws BadCipherTextException if the data is corrupt, altered or encrypted with a password, or the key is wrong
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public PlainText decrypt(CipherText cipherText, SecretKey key)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, "cipherText");
        Validate.notBlankCipherText(cipherText.getValue());
        requireAesKey(key);

        String value = cipherText.getValue().strip();
        if (!value.startsWith(KEY_TEXT_HEADER) || value.length() == KEY_TEXT_HEADER.length()) {
            throw FormatVersion.unknownCipherText(value, VERSION);
        }
        byte[] data = EncryptedText.decode(value.substring(KEY_TEXT_HEADER.length()));
        return new PlainText(Utf8.decrypted(AesUtil.decrypt(data, key, authenticated(KEY_TEXT_HEADER))));
    }

    /**
     * Encrypts bytes with an AES key. All the data is kept in memory. The IV is random, so one key can encrypt at most 2^32
     * texts and byte arrays in total, counted over every program that uses it. Replace it with a {@link KeyRing} before
     * that. Streams and files do not count, since each gets its own key.
     *
     * @param data the data to encrypt
     * @param key  the AES key
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public byte[] encrypt(byte[] data, SecretKey key) throws BadCipherConfigurationException {
        Validate.nonNull(data, "data");
        requireAesKey(key);

        byte[] encrypted = AesUtil.encrypt(data, key, authenticated(KEY_TEXT_HEADER));
        return ByteBuffer.allocate(BYTES_HEADER_LENGTH + encrypted.length)
                .put(VERSION)
                .put(KEY_MARKER)
                .put(encrypted)
                .array();
    }

    /**
     * Decrypts bytes created by {@link #encrypt(byte[], SecretKey)}.
     *
     * @param data the encrypted data
     * @param key  the AES key used for encryption
     * @return the decrypted data
     * @throws BadCipherTextException if the data is corrupt, altered or encrypted with a password, or the key is wrong
     * @throws BadCipherConfigurationException if the key is not a valid AES key
     */
    public byte[] decryptToBytes(byte[] data, SecretKey key)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(data, "data");
        requireAesKey(key);

        if (data.length < BYTES_HEADER_LENGTH || data[0] != VERSION || data[1] != KEY_MARKER) {
            throw FormatVersion.unknownCipherText(data, STREAM_VERSION);
        }
        byte[] encrypted = Arrays.copyOfRange(data, BYTES_HEADER_LENGTH, data.length);
        return AesUtil.decrypt(encrypted, key, authenticated(KEY_TEXT_HEADER));
    }

    /**
     * Encrypts a stream of up to 256 TiB with a password. Only a small part of the data is kept in memory. The
     * streams are not closed.
     *
     * @param in       the data to encrypt
     * @param out      receives the encrypted data
     * @param password the password the key is derived from, cannot be blank
     * @throws IOException if reading or writing fails
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public void encrypt(InputStream in, OutputStream out, Password password)
            throws IOException, BadCipherConfigurationException {
        requireStreams(in, out);
        requirePassword(password);

        byte[] salt = AesUtil.getRandomNonce(SALT_LENGTH_BYTE);
        byte[] header = streamHeader(keySizeInBytes(aesKeySize), salt);
        SecretKey streamKey = deriveKey(password, salt, aesKeySize);
        out.write(header);
        AesStream.encrypt(in, out, streamKey, ArrayUtils.addAll(header, associatedData));
    }

    /**
     * Decrypts a stream created by {@link #encrypt(InputStream, OutputStream, Password)}. The streams are not closed.
     *
     * <p>The data is written as it is decrypted. What is written is always genuine, but it may be incomplete. If an
     * exception is thrown, discard what has been written. The {@code decryptFile} methods do this for files.</p>
     *
     * @param in       the encrypted data
     * @param out      receives the decrypted data
     * @param password the password used for encryption
     * @throws IOException if reading or writing fails
     * @throws BadCipherTextException if the data is corrupt, altered or incomplete, or the password is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public void decrypt(InputStream in, OutputStream out, Password password)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        requireStreams(in, out);
        requirePassword(password);

        byte[] header = readStreamHeader(in);
        for (AesKeySize keySize : AesKeySize.values()) {
            if (header[1] == keySizeInBytes(keySize)) {
                SecretKey streamKey = deriveKey(password, saltOf(header), keySize);
                AesStream.decrypt(in, out, streamKey, ArrayUtils.addAll(header, associatedData));
                return;
            }
        }
        throw new BadCipherTextException("Unknown cipher text format");
    }

    /**
     * Encrypts a stream of up to 256 TiB with an AES key. Only a small part of the data is kept in memory. The
     * streams are not closed.
     *
     * @param in       the data to encrypt
     * @param out      receives the encrypted data
     * @param key      the AES key. Its value must be available, so it cannot be stored in hardware
     * @throws IOException if reading or writing fails
     * @throws BadCipherConfigurationException if the key cannot be used, for example because it is not 128, 192 or 256 bits
     */
    public void encrypt(InputStream in, OutputStream out, SecretKey key)
            throws IOException, BadCipherConfigurationException {
        requireStreams(in, out);
        requireAesKey(key);
        // Not checked when decrypting, since 0.10.0 could encrypt with other lengths
        if (!hasValidLength(key)) {
            throw new BadCipherConfigurationException(
                    new InvalidKeyException("The AES key must have 128, 192 or 256 bits"));
        }

        byte[] salt = AesUtil.getRandomNonce(SALT_LENGTH_BYTE);
        byte[] header = streamHeader(KEY_MARKER, salt);
        SecretKey streamKey = deriveStreamKey(key, salt);
        out.write(header);
        AesStream.encrypt(in, out, streamKey, ArrayUtils.addAll(header, associatedData));
    }

    /**
     * Decrypts a stream created by {@link #encrypt(InputStream, OutputStream, SecretKey)}. The streams are not closed.
     *
     * <p>The data is written as it is decrypted. What is written is always genuine, but it may be incomplete. If an
     * exception is thrown, discard what has been written. The {@code decryptFile} methods do this for files.</p>
     *
     * @param in       the encrypted data
     * @param out      receives the decrypted data
     * @param key      the AES key used for encryption
     * @throws IOException if reading or writing fails
     * @throws BadCipherTextException if the data is corrupt, altered or incomplete, or the key is wrong
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public void decrypt(InputStream in, OutputStream out, SecretKey key)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        requireStreams(in, out);
        requireAesKey(key);

        byte[] header = readStreamHeader(in);
        if (header[1] != KEY_MARKER) {
            throw new BadCipherTextException("Unknown cipher text format");
        }
        AesStream.decrypt(in, out, deriveStreamKey(key, saltOf(header)), ArrayUtils.addAll(header, associatedData));
    }

    /**
     * Encrypts the plain text with the current key of the key ring. The id of the key is stored with the data. The IV is
     * random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every program that uses
     * it. Add a new current key before that.
     *
     * @param plainText the text to encrypt, can be empty
     * @param keys      the key ring
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public CipherText encrypt(PlainText plainText, KeyRing keys) throws BadCipherConfigurationException {
        Validate.nonNull(plainText, "plainText");
        Validate.nonNull(keys, "keys");

        String header = keyIdTextHeader(keys.currentId());
        byte[] data = Utf8.encode(plainText.getValue());
        return new CipherText(
                header + EncodingUtil.base64Encode(AesUtil.encrypt(data, keys.currentKey(), authenticated(header))));
    }

    /**
     * Decrypts cipher text created by {@link #encrypt(PlainText, KeyRing)}, with the key it was encrypted with. Cipher text
     * created by {@link #encrypt(PlainText, SecretKey)} has no key id, so there all the keys are tried.
     *
     * @param cipherText the encrypted data
     * @param keys       the key ring
     * @return the decrypted text
     * @throws BadCipherTextException if the data is corrupt or altered, or the key ring does not have the key
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public PlainText decrypt(CipherText cipherText, KeyRing keys)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(cipherText, "cipherText");
        Validate.notBlankCipherText(cipherText.getValue());
        Validate.nonNull(keys, "keys");

        String value = cipherText.getValue().strip();
        String id = keyIdOf(value);
        String header = id == null ? KEY_TEXT_HEADER : keyIdTextHeader(id);
        if (value.length() == header.length()) {
            throw new BadCipherTextException("Unknown cipher text format");
        }
        byte[] data = EncryptedText.decode(value.substring(header.length()));
        return new PlainText(Utf8.decrypted(open(data, keys, id)));
    }

    /**
     * Encrypts bytes with the current key of the key ring. All the data is kept in memory. The id of the key is stored with
     * the data. The IV is random, so one key can encrypt at most 2^32 texts and byte arrays in total, counted over every
     * program that uses it. Add a new current key before that.
     *
     * @param data the data to encrypt
     * @param keys the key ring
     * @return the encrypted data
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public byte[] encrypt(byte[] data, KeyRing keys) throws BadCipherConfigurationException {
        Validate.nonNull(data, "data");
        Validate.nonNull(keys, "keys");

        byte[] encrypted = AesUtil.encrypt(data, keys.currentKey(), authenticated(keyIdTextHeader(keys.currentId())));
        return ArrayUtils.addAll(keyIdHeader(VERSION, keys.currentId()), encrypted);
    }

    /**
     * Decrypts bytes created by {@link #encrypt(byte[], KeyRing)}, with the key they were encrypted with. Bytes created by
     * {@link #encrypt(byte[], SecretKey)} have no key id, so there all the keys are tried.
     *
     * @param data the encrypted data
     * @param keys the key ring
     * @return the decrypted data
     * @throws BadCipherTextException if the data is corrupt or altered, or the key ring does not have the key
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public byte[] decryptToBytes(byte[] data, KeyRing keys)
            throws BadCipherConfigurationException, BadCipherTextException {
        Validate.nonNull(data, "data");
        Validate.nonNull(keys, "keys");

        String id = keyIdOf(data);
        int headerLength = id == null ? BYTES_HEADER_LENGTH : keyIdHeader(VERSION, id).length;
        return open(Arrays.copyOfRange(data, headerLength, data.length), keys, id);
    }

    /**
     * Encrypts a stream of up to 256 TiB with the current key of the key ring. Only a small part of the data is kept in
     * memory. The id of the key is stored with the data. The streams are not closed.
     *
     * @param in   the data to encrypt
     * @param out  receives the encrypted data
     * @param keys the key ring. The value of the current key must be available, so it cannot be stored in hardware
     * @throws IOException if reading or writing fails
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public void encrypt(InputStream in, OutputStream out, KeyRing keys)
            throws IOException, BadCipherConfigurationException {
        requireStreams(in, out);
        Validate.nonNull(keys, "keys");

        byte[] salt = AesUtil.getRandomNonce(SALT_LENGTH_BYTE);
        byte[] header = ArrayUtils.addAll(keyIdHeader(STREAM_VERSION, keys.currentId()), salt);
        SecretKey streamKey = deriveStreamKey(keys.currentKey(), salt);
        out.write(header);
        AesStream.encrypt(in, out, streamKey, ArrayUtils.addAll(header, associatedData));
    }

    /**
     * Decrypts a stream created by {@link #encrypt(InputStream, OutputStream, KeyRing)}, with the key it was encrypted with.
     * The streams are not closed. A stream created with a key instead of a key ring has no key id, and must be decrypted
     * with the key.
     *
     * <p>The data is written as it is decrypted. What is written is always genuine, but it may be incomplete. If an
     * exception is thrown, discard what has been written. The {@code decryptFile} methods do this for files.</p>
     *
     * @param in   the encrypted data
     * @param out  receives the decrypted data
     * @param keys the key ring
     * @throws IOException if reading or writing fails
     * @throws BadCipherTextException if the data is corrupt, altered or incomplete, or the key ring does not have the key
     * @throws BadCipherConfigurationException if the key cannot be used
     */
    public void decrypt(InputStream in, OutputStream out, KeyRing keys)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        requireStreams(in, out);
        Validate.nonNull(keys, "keys");

        byte[] start = in.readNBytes(BYTES_HEADER_LENGTH);
        if (start.length == BYTES_HEADER_LENGTH && start[0] == STREAM_VERSION && start[1] == KEY_MARKER) {
            throw new BadCipherTextException("The stream has no key id. Decrypt it with the key instead of a key ring");
        }
        int idLength = Math.max(in.read(), 0);
        byte[] idHeader = ArrayUtils.addAll(ArrayUtils.add(start, (byte) idLength), in.readNBytes(idLength));
        String id = readKeyId(idHeader, STREAM_VERSION);
        byte[] salt = in.readNBytes(SALT_LENGTH_BYTE);
        if (salt.length < SALT_LENGTH_BYTE) {
            throw new BadCipherTextException("The cipher text is too short");
        }
        byte[] header = ArrayUtils.addAll(idHeader, salt);
        AesStream.decrypt(in, out, deriveStreamKey(keys.key(id), salt), ArrayUtils.addAll(header, associatedData));
    }

    /**
     * Encrypts a file of up to 256 TiB with a password.
     *
     * <p>The result has the same format as a stream. It is first written to a temporary file in the same directory, so the target is either complete or
     * not there at all.</p>
     *
     * @param source the file to encrypt
     * @param target the encrypted file, which cannot exist
     * @param password the password the key is derived from, cannot be blank
     * @throws java.nio.file.FileAlreadyExistsException if the target exists
     * @throws IOException if reading or writing fails
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public void encryptFile(Path source, Path target, Password password)
            throws IOException, BadCipherConfigurationException {
        requireNewTarget(source, target);
        try (InputStream in = Files.newInputStream(source);
                TemporaryFile file = TemporaryFile.withDefaultPermissions(target, TEMPORARY_PREFIX)) {
            encrypt(in, file.out(), password);
            file.moveToNewTarget();
        }
    }

    /**
     * Encrypts a file of up to 256 TiB with an AES key.
     *
     * <p>The result has the same format as a stream. It is first written to a temporary file in the same directory, so the target is either complete or
     * not there at all.</p>
     *
     * @param source the file to encrypt
     * @param target the encrypted file, which cannot exist
     * @param key the AES key. Its value must be available, so it cannot be stored in hardware
     * @throws java.nio.file.FileAlreadyExistsException if the target exists
     * @throws IOException if reading or writing fails
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key
     */
    public void encryptFile(Path source, Path target, SecretKey key)
            throws IOException, BadCipherConfigurationException {
        requireNewTarget(source, target);
        try (InputStream in = Files.newInputStream(source);
                TemporaryFile file = TemporaryFile.withDefaultPermissions(target, TEMPORARY_PREFIX)) {
            encrypt(in, file.out(), key);
            file.moveToNewTarget();
        }
    }

    /**
     * Encrypts a file of up to 256 TiB with the current key of the key ring.
     *
     * <p>The result has the same format as a stream. It is first written to a temporary file in the same directory, so the target is either complete or
     * not there at all.</p>
     *
     * @param source the file to encrypt
     * @param target the encrypted file, which cannot exist
     * @param keys the key ring
     * @throws java.nio.file.FileAlreadyExistsException if the target exists
     * @throws IOException if reading or writing fails
     * @throws BadCipherConfigurationException if the cipher cannot be set up, for example because of the key
     */
    public void encryptFile(Path source, Path target, KeyRing keys)
            throws IOException, BadCipherConfigurationException {
        requireNewTarget(source, target);
        try (InputStream in = Files.newInputStream(source);
                TemporaryFile file = TemporaryFile.withDefaultPermissions(target, TEMPORARY_PREFIX)) {
            encrypt(in, file.out(), keys);
            file.moveToNewTarget();
        }
    }

    /**
     * Decrypts a file of up to 256 TiB with a password.
     *
     * <p>Files and streams have the same format. The result is first written to a temporary file in the same directory, so the target is either complete or
     * not there at all.</p>
     *
     * <p>Only the owner has access to the decrypted file. Without POSIX permissions, such as on Windows, the permissions are
     * inherited from the directory. On macOS, ACLs that the directory gives to new files still apply. If the process is stopped, the temporary file can be left, with a part of the decrypted
     * data.</p>
     *
     * @param source the encrypted file
     * @param target the decrypted file, which cannot exist
     * @param password the password used for encryption
     * @throws java.nio.file.FileAlreadyExistsException if the target exists
     * @throws IOException if reading or writing fails
     * @throws BadCipherTextException if the data is corrupt, altered or incomplete, or the password is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public void decryptFile(Path source, Path target, Password password)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        requireNewTarget(source, target);
        try (InputStream in = Files.newInputStream(source);
                TemporaryFile file = TemporaryFile.forOwner(target, TEMPORARY_PREFIX)) {
            decrypt(in, file.out(), password);
            file.moveToNewTarget();
        }
    }

    /**
     * Decrypts a file of up to 256 TiB with an AES key.
     *
     * <p>Files and streams have the same format. The result is first written to a temporary file in the same directory, so the target is either complete or
     * not there at all.</p>
     *
     * <p>Only the owner has access to the decrypted file. Without POSIX permissions, such as on Windows, the permissions are
     * inherited from the directory. On macOS, ACLs that the directory gives to new files still apply. If the process is stopped, the temporary file can be left, with a part of the decrypted
     * data.</p>
     *
     * @param source the encrypted file
     * @param target the decrypted file, which cannot exist
     * @param key the AES key used for encryption
     * @throws java.nio.file.FileAlreadyExistsException if the target exists
     * @throws IOException if reading or writing fails
     * @throws BadCipherTextException if the data is corrupt, altered or incomplete, or the key is wrong
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public void decryptFile(Path source, Path target, SecretKey key)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        requireNewTarget(source, target);
        try (InputStream in = Files.newInputStream(source);
                TemporaryFile file = TemporaryFile.forOwner(target, TEMPORARY_PREFIX)) {
            decrypt(in, file.out(), key);
            file.moveToNewTarget();
        }
    }

    /**
     * Decrypts a file of up to 256 TiB with the key it was encrypted with.
     *
     * <p>Files and streams have the same format. The result is first written to a temporary file in the same directory, so the target is either complete or
     * not there at all.</p>
     *
     * <p>Only the owner has access to the decrypted file. Without POSIX permissions, such as on Windows, the permissions are
     * inherited from the directory. On macOS, ACLs that the directory gives to new files still apply. If the process is stopped, the temporary file can be left, with a part of the decrypted
     * data.</p>
     *
     * @param source the encrypted file
     * @param target the decrypted file, which cannot exist
     * @param keys the key ring
     * @throws java.nio.file.FileAlreadyExistsException if the target exists
     * @throws IOException if reading or writing fails
     * @throws BadCipherTextException if the data is corrupt, altered or incomplete, or the key ring does not have the key
     * @throws BadCipherConfigurationException if the cipher cannot be set up
     */
    public void decryptFile(Path source, Path target, KeyRing keys)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        requireNewTarget(source, target);
        try (InputStream in = Files.newInputStream(source);
                TemporaryFile file = TemporaryFile.forOwner(target, TEMPORARY_PREFIX)) {
            decrypt(in, file.out(), keys);
            file.moveToNewTarget();
        }
    }

    private static void requireNewTarget(Path source, Path target) throws FileAlreadyExistsException {
        Validate.nonNull(source, "source");
        Validate.nonNull(target, "target");
        if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(target.toString(), null, "The target already exists");
        }
    }

    /** Returns the key id, or null if the text is encrypted with a key without id. */
    static String keyIdOf(String cipherText) throws BadCipherTextException {
        if (cipherText.startsWith(KEY_TEXT_HEADER)) {
            return null;
        }
        int end = cipherText.indexOf('.', KEY_ID_TEXT_HEADER.length());
        if (cipherText.startsWith(KEY_ID_TEXT_HEADER) && end > 0) {
            String id = cipherText.substring(KEY_ID_TEXT_HEADER.length(), end);
            if (KeyRing.isValidId(id)) {
                return id;
            }
        }
        throw FormatVersion.unknownCipherText(cipherText, VERSION);
    }

    /** Returns the key id, or null if the data is encrypted with a key without id. */
    static String keyIdOf(byte[] data) throws BadCipherTextException {
        if (data.length >= BYTES_HEADER_LENGTH && data[0] == VERSION && data[1] == KEY_MARKER) {
            return null;
        }
        return readKeyId(data, VERSION);
    }

    private static String readKeyId(byte[] data, byte version) throws BadCipherTextException {
        int idStart = BYTES_HEADER_LENGTH + 1;
        if (data.length > idStart && data[0] == version && data[1] == KEY_ID_MARKER) {
            int idEnd = idStart + Byte.toUnsignedInt(data[BYTES_HEADER_LENGTH]);
            if (data.length >= idEnd) {
                String id = new String(data, idStart, idEnd - idStart, StandardCharsets.US_ASCII);
                if (KeyRing.isValidId(id)) {
                    return id;
                }
            }
        }
        throw FormatVersion.unknownCipherText(data, STREAM_VERSION);
    }

    private static String keyIdTextHeader(String id) {
        return KEY_ID_TEXT_HEADER + id + ".";
    }

    private static byte[] keyIdHeader(byte version, String id) {
        byte[] encodedId = id.getBytes(StandardCharsets.US_ASCII);
        return ByteBuffer.allocate(BYTES_HEADER_LENGTH + 1 + encodedId.length)
                .put(version)
                .put(KEY_ID_MARKER)
                .put((byte) encodedId.length)
                .put(encodedId)
                .array();
    }

    private byte[] open(byte[] data, KeyRing keys, String id)
            throws BadCipherConfigurationException, BadCipherTextException {
        if (id != null) {
            return AesUtil.decrypt(data, keys.key(id), authenticated(keyIdTextHeader(id)));
        }
        BadCipherTextException failure = null;
        for (SecretKey key : keys.allKeys()) {
            try {
                return AesUtil.decrypt(data, key, authenticated(KEY_TEXT_HEADER));
            } catch (BadCipherTextException e) {
                failure = e;
            }
        }
        throw failure; // a key ring is never empty
    }

    private static byte[] streamHeader(byte keySize, byte[] salt) {
        return ByteBuffer.allocate(BYTES_HEADER_LENGTH + SALT_LENGTH_BYTE)
                .put(STREAM_VERSION)
                .put(keySize)
                .put(salt)
                .array();
    }

    private static byte[] readStreamHeader(InputStream in) throws IOException, BadCipherTextException {
        byte[] header = in.readNBytes(BYTES_HEADER_LENGTH + SALT_LENGTH_BYTE);
        if (header.length < BYTES_HEADER_LENGTH + SALT_LENGTH_BYTE || header[0] != STREAM_VERSION) {
            throw FormatVersion.unknownCipherText(header, STREAM_VERSION);
        }
        return header;
    }

    private static byte[] saltOf(byte[] streamHeader) {
        return Arrays.copyOfRange(streamHeader, BYTES_HEADER_LENGTH, streamHeader.length);
    }

    /** Every stream needs its own key, since the nonces are the same for all streams. */
    private static SecretKey deriveStreamKey(SecretKey key, byte[] salt) throws BadCipherConfigurationException {
        byte[] encoded = key.getEncoded(); // not cleared, since it could be the array inside the key
        if (encoded == null) {
            throw new BadCipherConfigurationException(
                    new InvalidKeyException("The value of the key is not available, which is needed for streams"));
        }
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(encoded, salt, STREAM_INFO));
        byte[] streamKey = new byte[AesKeySize.BIT_256.getKeySize() / Byte.SIZE];
        hkdf.generateBytes(streamKey, 0, streamKey.length);
        SecretKey result = new SecretKeySpec(streamKey, "AES"); // makes its own copy
        Arrays.fill(streamKey, (byte) 0);
        return result;
    }

    private static void requireStreams(InputStream in, OutputStream out) {
        Validate.nonNull(in, "in");
        Validate.nonNull(out, "out");
    }

    private byte[] seal(byte[] data, Password password) throws BadCipherConfigurationException {
        byte[] salt = AesUtil.getRandomNonce(SALT_LENGTH_BYTE);
        byte[] encrypted =
                AesUtil.encrypt(data, deriveKey(password, salt, aesKeySize), authenticated(textHeader(aesKeySize)));
        return ByteBuffer.allocate(salt.length + encrypted.length)
                .put(salt)
                .put(encrypted)
                .array();
    }

    private byte[] open(byte[] data, Password password, AesKeySize keySize)
            throws BadCipherConfigurationException, BadCipherTextException {
        if (data.length < SALT_LENGTH_BYTE) {
            throw new BadCipherTextException("The cipher text is too short");
        }
        byte[] salt = Arrays.copyOf(data, SALT_LENGTH_BYTE);
        byte[] encrypted = Arrays.copyOfRange(data, SALT_LENGTH_BYTE, data.length);
        return AesUtil.decrypt(encrypted, deriveKey(password, salt, keySize), authenticated(textHeader(keySize)));
    }

    private static SecretKey deriveKey(Password password, byte[] salt, AesKeySize keySize)
            throws BadCipherConfigurationException {
        char[] characters = password.getValue().toCharArray();
        try {
            return AesUtil.getAESKeyFromPassword(characters, salt, keySize.getKeySize());
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException(e);
        } finally {
            Arrays.fill(characters, '\0');
        }
    }

    private static String textHeader(AesKeySize keySize) {
        return "v" + VERSION + "." + keySize.getKeySize() + ".";
    }

    /**
     * The text header is authenticated for both variants, since it holds the same values as the byte header. No header is
     * the start of another one, so it cannot be confused with the associated data that follows.
     */
    private byte[] authenticated(String textHeader) {
        return ArrayUtils.addAll(textHeader.getBytes(StandardCharsets.US_ASCII), associatedData);
    }

    private static byte keySizeInBytes(AesKeySize keySize) {
        return (byte) (keySize.getKeySize() / Byte.SIZE);
    }

    private static void requirePassword(Password password) {
        Validate.nonNull(password, "password");
        Validate.nonBlank(password.getValue(), () -> new IllegalArgumentException("Password cannot be blank"));
        Utf8.requireValid(password.getValue());
    }

    /** The length is unknown if the key is stored in hardware. The key is then accepted here. */
    static boolean hasValidLength(SecretKey key) {
        byte[] encoded = key.getEncoded();
        return encoded == null || encoded.length == 16 || encoded.length == 24 || encoded.length == 32;
    }

    private static void requireAesKey(SecretKey key) throws BadCipherConfigurationException {
        Validate.nonNull(key, "key");
        if (!"AES".equals(key.getAlgorithm())) {
            throw new BadCipherConfigurationException(
                    new InvalidKeyException("The key must be an AES key, but was: " + key.getAlgorithm()));
        }
    }
}
