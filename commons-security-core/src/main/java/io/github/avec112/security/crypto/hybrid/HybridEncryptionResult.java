package io.github.avec112.security.crypto.hybrid;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParseException;
import io.github.avec112.security.crypto.aes.AesKeySize;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.internal.FormatVersion;
import java.util.Objects;
import org.apache.commons.lang3.StringUtils;

/**
 * The result of a hybrid encryption. Store it with {@link #toJson()}, and read it with {@link #fromJson(String)}. The
 * parts are not available one by one, so that the format can change in a later version without breaking code.
 */
public final class HybridEncryptionResult {
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

    /** Decides the algorithms and the layout of the data. 1.0 was used by version 0.9.0. */
    static final String VERSION = "2.0";

    // The names of the fields and the constants of AesKeySize are part of the JSON, and can never be changed
    private final String version;
    private final CipherText cipherText;
    private final String encryptedKey;
    private final AesKeySize aesKeySize;

    HybridEncryptionResult(CipherText cipherText, String encryptedKey, AesKeySize aesKeySize) {
        this.version = VERSION;
        this.cipherText = cipherText;
        this.encryptedKey = encryptedKey;
        this.aesKeySize = aesKeySize;
    }

    /**
     * Writes the result as JSON, for storage and transmission.
     *
     * @return the JSON text
     */
    public String toJson() {
        return GSON.toJson(this);
    }

    /**
     * Reads a result from JSON. The data is only authenticated when it is decrypted.
     *
     * @param json the JSON text from {@link #toJson()}
     * @return the result
     * @throws BadCipherTextException if the JSON is malformed or empty, or a part is missing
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
        result.requireComplete();
        return result;
    }

    /** A result read from JSON may lack any of the parts. A newer version can have others, and is reported as that. */
    void requireComplete() throws BadCipherTextException {
        if (!isComplete()) {
            if (StringUtils.isNotBlank(version)) {
                requireSupportedVersion();
            }
            throw new BadCipherTextException("The encrypted data is incomplete");
        }
    }

    void requireSupportedVersion() throws BadCipherTextException {
        if (!VERSION.equals(version)) {
            throw new BadCipherTextException(
                    version.matches("\\d{1,3}\\.\\d{1,3}")
                            ? FormatVersion.notSupported(version)
                            : "Unknown version of the encrypted data: " + version);
        }
    }

    private boolean isComplete() {
        return StringUtils.isNotBlank(version)
                && cipherText != null
                && StringUtils.isNotBlank(cipherText.getValue())
                && StringUtils.isNotBlank(encryptedKey)
                && aesKeySize != null;
    }

    CipherText getCipherText() {
        return cipherText;
    }

    String getEncryptedKey() {
        return encryptedKey;
    }

    AesKeySize getAesKeySize() {
        return aesKeySize;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof HybridEncryptionResult)) {
            return false;
        }
        HybridEncryptionResult other = (HybridEncryptionResult) o;
        return Objects.equals(version, other.version)
                && Objects.equals(cipherText, other.cipherText)
                && Objects.equals(encryptedKey, other.encryptedKey)
                && aesKeySize == other.aesKeySize;
    }

    @Override
    public int hashCode() {
        return Objects.hash(version, cipherText, encryptedKey, aesKeySize);
    }

    /** Without the data, which is long and of no use in a log. */
    @Override
    public String toString() {
        return "HybridEncryptionResult(version=" + version + ", aesKeySize=" + aesKeySize + ")";
    }
}
