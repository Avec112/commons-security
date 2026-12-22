package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.internal.Validate;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import javax.crypto.SecretKey;

/**
 * AES keys with ids, which makes it possible to replace a key without losing access to existing data. New data is
 * encrypted with the current key. The id is stored with the data, so that the right key is used for decryption.
 *
 * <p>Instances are immutable, so they can be reused and shared between threads.</p>
 *
 * <pre>{@code
 * KeyRing keys = KeyRing.of("2027", newKey).withOldKey("2026", oldKey);
 * CipherText cipherText = AesCipher.withDefaults().encrypt(new PlainText("Secret text"), keys);
 * }</pre>
 */
public final class KeyRing {

    private static final Pattern ID = Pattern.compile("[A-Za-z0-9_-]{1,64}");

    private final String currentId;
    private final Map<String, SecretKey> keys;

    private KeyRing(String currentId, Map<String, SecretKey> keys) {
        this.currentId = currentId;
        this.keys = keys;
    }

    /**
     * Returns a key ring with one key, which is used for encryption.
     *
     * @param id  the id of the key: 1 to 64 letters (a-z), digits, hyphens or underscores. It is not secret, and can be
     *            read by anyone who has the encrypted data. Never use the same id for another key
     * @param key the AES key
     * @return the key ring
     * @throws IllegalArgumentException if the id or the key is not valid
     */
    public static KeyRing of(String id, SecretKey key) {
        return new KeyRing(id, Map.of(requireId(id), requireAesKey(key)));
    }

    /**
     * Returns a copy with one more key, which is only used for decryption.
     *
     * @param id  the id that was used when the data was encrypted
     * @param key the AES key
     * @return a new key ring
     * @throws IllegalArgumentException if the id or the key is not valid, or the id is already in use
     */
    public KeyRing withOldKey(String id, SecretKey key) {
        Map<String, SecretKey> copy = new LinkedHashMap<>(keys);
        if (copy.putIfAbsent(requireId(id), requireAesKey(key)) != null) {
            throw new IllegalArgumentException("The key ring already has a key with the id " + id);
        }
        return new KeyRing(currentId, Collections.unmodifiableMap(copy));
    }

    /**
     * Checks if the data is encrypted with another key than the current one, or has no key id. An old key can be removed
     * when all the data has been decrypted, and no data needs it. Only the key id is read, so this does not tell whether
     * the data is genuine, or can be decrypted.
     *
     * @param cipherText data encrypted with a key ring or an AES key
     * @return true if the data should be decrypted and encrypted again
     * @throws BadCipherTextException if the data is in another format, for example because it belongs to a password
     */
    public boolean needsReencryption(CipherText cipherText) throws BadCipherTextException {
        Validate.nonNull(cipherText, "cipherText");
        return !currentId.equals(AesCipher.keyIdOf(cipherText.getValue().strip()));
    }

    /**
     * Checks if the data is encrypted with another key than the current one, or has no key id. The same as
     * {@link #needsReencryption(CipherText)}, for bytes. Streams are not supported.
     *
     * @param data data encrypted with a key ring or an AES key
     * @return true if the data should be decrypted and encrypted again
     * @throws BadCipherTextException if the data is in another format, for example because it belongs to a password
     */
    public boolean needsReencryption(byte[] data) throws BadCipherTextException {
        Validate.nonNull(data, "data");
        return !currentId.equals(AesCipher.keyIdOf(data));
    }

    /**
     * Returns the id of the key that the data is encrypted with, for example to count how much data still needs an old key.
     * No key is needed. Only the id is read, so this does not tell whether the data is genuine, or can be decrypted. The id is
     * not authenticated before the data is decrypted, so do not trust it for anything else.
     *
     * @param cipherText data encrypted with a key ring or an AES key
     * @return the key id, or empty if the data is encrypted with an AES key without a key ring
     * @throws BadCipherTextException if the data is in another format, for example because it belongs to a password
     */
    public static Optional<String> keyIdOf(CipherText cipherText) throws BadCipherTextException {
        Validate.nonNull(cipherText, "cipherText");
        return Optional.ofNullable(AesCipher.keyIdOf(cipherText.getValue().strip()));
    }

    /**
     * Returns the id of the key that the data is encrypted with. The same as {@link #keyIdOf(CipherText)}, for bytes. Streams
     * and files are not supported.
     *
     * @param data data encrypted with a key ring or an AES key
     * @return the key id, or empty if the data is encrypted with an AES key without a key ring
     * @throws BadCipherTextException if the data is in another format, for example because it belongs to a password
     */
    public static Optional<String> keyIdOf(byte[] data) throws BadCipherTextException {
        Validate.nonNull(data, "data");
        return Optional.ofNullable(AesCipher.keyIdOf(data));
    }

    /** Has the ids, which are not secret, but not the keys. */
    @Override
    public String toString() {
        return "KeyRing(current=" + currentId + ", old="
                + keys.keySet().stream().filter(id -> !id.equals(currentId)).toList() + ")";
    }

    static boolean isValidId(String id) {
        return ID.matcher(id).matches();
    }

    String currentId() {
        return currentId;
    }

    SecretKey currentKey() {
        return keys.get(currentId);
    }

    Collection<SecretKey> allKeys() {
        return keys.values();
    }

    SecretKey key(String id) throws BadCipherTextException {
        SecretKey key = keys.get(id);
        if (key == null) {
            throw new BadCipherTextException("The key ring has no key with the id " + id);
        }
        return key;
    }

    private static String requireId(String id) {
        Validate.nonNull(id, "id");
        if (!isValidId(id)) {
            throw new IllegalArgumentException(
                    "The key id must be 1 to 64 letters (a-z), digits, hyphens or underscores");
        }
        return id;
    }

    private static SecretKey requireAesKey(SecretKey key) {
        Validate.nonNull(key, "key");
        if (!"AES".equals(key.getAlgorithm())) {
            throw new IllegalArgumentException("The key must be an AES key, but was: " + key.getAlgorithm());
        }
        if (!AesCipher.hasValidLength(key)) {
            throw new IllegalArgumentException("The AES key must have 128, 192 or 256 bits");
        }
        return key;
    }
}
