package io.github.avec112.security.crypto.rsa;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.domain.CipherText;
import io.github.avec112.security.crypto.domain.PlainText;
import java.security.KeyPair;
import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;

/** The format must not depend on the order of the providers, which the application may change at any time. */
@Isolated("Changes the order of the security providers")
class RsaCipherProviderTest {

    private static final PlainText PLAIN_TEXT = new PlainText("Secret");

    @Test
    void decryptsWithAnyOrderOfTheProviders() throws Exception {
        KeyPair keyPair = KeyGeneratorUtil.generateRsaKeyPair2048();
        int originalPosition = moveBouncyCastleTo(1);
        try {
            CipherText fromFirst = RsaCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());

            moveBouncyCastleTo(Security.getProviders().length);
            CipherText fromLast = RsaCipher.withDefaults().encrypt(PLAIN_TEXT, keyPair.getPublic());

            assertThat(RsaCipher.withDefaults().decrypt(fromFirst, keyPair.getPrivate()))
                    .isEqualTo(PLAIN_TEXT);

            moveBouncyCastleTo(1);
            assertThat(RsaCipher.withDefaults().decrypt(fromLast, keyPair.getPrivate()))
                    .isEqualTo(PLAIN_TEXT);
        } finally {
            moveBouncyCastleTo(originalPosition);
        }
    }

    /** Returns the previous position. */
    private static int moveBouncyCastleTo(int position) {
        Provider[] providers = Security.getProviders();
        Provider bouncyCastle = Security.getProvider("BC");
        int previous = Arrays.asList(providers).indexOf(bouncyCastle) + 1;
        Security.removeProvider("BC");
        Security.insertProviderAt(bouncyCastle, position);
        return previous;
    }
}
