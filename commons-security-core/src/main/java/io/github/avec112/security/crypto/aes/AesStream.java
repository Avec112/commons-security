package io.github.avec112.security.crypto.aes;

import io.github.avec112.security.crypto.error.BadCipherConfigurationException;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.internal.BouncyCastleProviderInitializer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * AES-GCM of a stream in chunks of 64 KiB, so that each chunk is authenticated before it is written. The key can only be
 * used for one stream, since the nonces are not random: seven zero bytes, the number of the chunk in four bytes, and one
 * byte that is 1 for the last chunk. Chunks can therefore not be moved, and it is detected if the end is missing.
 */
final class AesStream extends BouncyCastleProviderInitializer {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int CHUNK_LENGTH = 64 * 1024;
    private static final int TAG_LENGTH = 16;
    private static final int NONCE_LENGTH = 12;
    private static final int COUNTER_POSITION = 7;
    private static final int LAST_CHUNK_POSITION = 11;
    private static final long MAX_CHUNKS = 1L << Integer.SIZE;

    private AesStream() {}

    static void encrypt(InputStream in, OutputStream out, SecretKey key, byte[] authenticated)
            throws IOException, BadCipherConfigurationException {
        try {
            process(Cipher.ENCRYPT_MODE, CHUNK_LENGTH, in, out, key, authenticated);
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException(e);
        }
    }

    static void decrypt(InputStream in, OutputStream out, SecretKey key, byte[] authenticated)
            throws IOException, BadCipherConfigurationException, BadCipherTextException {
        try {
            process(Cipher.DECRYPT_MODE, CHUNK_LENGTH + TAG_LENGTH, in, out, key, authenticated);
        } catch (BadPaddingException e) {
            throw new BadCipherTextException(
                    "Decryption failed due to corrupt cipher text, wrong key or wrong associated data", e);
        } catch (GeneralSecurityException e) {
            throw new BadCipherConfigurationException(e);
        }
    }

    private static void process(
            int mode, int chunkLength, InputStream in, OutputStream out, SecretKey key, byte[] authenticated)
            throws IOException, GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION, PROVIDER);
        byte[] chunk = in.readNBytes(chunkLength);
        for (long index = 0; ; index++) {
            if (index == MAX_CHUNKS) {
                throw new IOException("The stream is too long");
            }
            // The next chunk must be read first, to know if this is the last one
            byte[] next = in.readNBytes(chunkLength);
            boolean last = next.length == 0;
            cipher.init(mode, key, new GCMParameterSpec(TAG_LENGTH * Byte.SIZE, nonce(index, last)));
            cipher.updateAAD(authenticated);
            out.write(cipher.doFinal(chunk));
            if (last) {
                return;
            }
            chunk = next;
        }
    }

    private static byte[] nonce(long index, boolean last) {
        return ByteBuffer.allocate(NONCE_LENGTH)
                .putInt(COUNTER_POSITION, (int) index)
                .put(LAST_CHUNK_POSITION, (byte) (last ? 1 : 0))
                .array();
    }
}
