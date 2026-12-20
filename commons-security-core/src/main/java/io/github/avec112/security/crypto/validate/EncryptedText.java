package io.github.avec112.security.crypto.validate;

import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.encoding.EncodingUtil;

/** Decodes the Base64 part of encrypted text. Only for internal use. */
public final class EncryptedText {

    private EncryptedText() {}

    /**
     * Decodes Base64, with the exception that is used for other corrupt data.
     *
     * @param encoded the Base64 text
     * @return the decoded bytes
     * @throws BadCipherTextException if the text is blank or not valid Base64
     */
    public static byte[] decode(String encoded) throws BadCipherTextException {
        try {
            return EncodingUtil.base64Decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new BadCipherTextException("The encrypted data is not valid Base64", e);
        }
    }
}
