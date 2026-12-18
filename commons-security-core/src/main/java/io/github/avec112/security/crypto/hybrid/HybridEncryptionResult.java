package io.github.avec112.security.crypto.hybrid;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParseException;
import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import lombok.AllArgsConstructor;
import lombok.Getter;

/**
 * This class represents the result of a Hybrid Encryption operation.
 *
 * <p>Supports JSON serialization and deserialization for storage and transmission.</p>
 */
@Getter
@AllArgsConstructor
public class HybridEncryptionResult {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    /** Decides the algorithms and the layout of the data. 1.0 was used by version 0.9.0. */
    static final String VERSION = "2.0";

    private final String version;
    private final CipherText cipherText;
    private final String encryptedKey;
    private final AesKeySize aesKeySize;

    /**
     * Creates a new HybridEncryptionResult with the current version.
     */
    public HybridEncryptionResult(CipherText cipherText, String encryptedKey, AesKeySize aesKeySize) {
        this(VERSION, cipherText, encryptedKey, aesKeySize);
    }

    /**
     * Serializes this object to JSON format.
     *
     * @return JSON string representation
     */
    public String toJson() {
        return GSON.toJson(this);
    }

    /**
     * Deserializes a HybridEncryptionResult from JSON format.
     *
     * @param json the JSON string to parse
     * @return the deserialized HybridEncryptionResult
     * @throws BadCipherTextException if the JSON is malformed or empty
     */
    public static HybridEncryptionResult fromJson(String json) throws BadCipherTextException {
        HybridEncryptionResult result;
        try {
            result = GSON.fromJson(json, HybridEncryptionResult.class);
        } catch (JsonParseException e) {
            throw new BadCipherTextException("The encrypted data is not valid JSON", e);
        }
        if (result == null) {
            throw new BadCipherTextException("The encrypted data is empty");
        }
        return result;
    }

    /**
     * Returns a human-readable description of the AES encryption configuration.
     *
     * @return a string in the format "MODE@KEY_SIZE-bit" (e.g., "GCM@256-bit")
     */
    public String describe() {
        return String.format("GCM@%d-bit", aesKeySize.getKeySize());
    }
}
