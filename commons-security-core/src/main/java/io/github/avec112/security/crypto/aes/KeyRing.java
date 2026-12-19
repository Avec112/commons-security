package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.error.MissingCipherTextException;
import io.github.avec112.security.crypto.error.MissingKeyException;
import io.github.avec112.security.crypto.validate.Validate;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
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
     * when no data needs it. The data is not decrypted, so this does not tell whether it is genuine.
     *
     * @param cipherText data encrypted with a key ring or an AES key
     * @return true if the data should be decrypted and encrypted again
     * @throws BadCipherTextException if the data is in another format, for example because it belongs to a password
     */
    public boolean needsReencryption(CipherText cipherText) throws BadCipherTextException {
        Validate.nonNull(cipherText, MissingCipherTextException::new);
        Validate.nonNull(cipherText.getValue(), MissingCipherTextException::new);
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
        Validate.nonNull(key, MissingKeyException::new);
        if (!"AES".equals(key.getAlgorithm())) {
            throw new IllegalArgumentException("The key must be an AES key, but was: " + key.getAlgorithm());
        }
        byte[] encoded = key.getEncoded(); // null if it is stored in hardware
        if (encoded != null && encoded.length != 16 && encoded.length != 24 && encoded.length != 32) {
            throw new IllegalArgumentException("The AES key must have 128, 192 or 256 bits");
        }
        return key;
    }
}
