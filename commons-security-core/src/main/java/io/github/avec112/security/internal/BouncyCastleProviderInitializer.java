package io.github.avec112.security.internal;

import java.security.Provider;
import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Gives access to BouncyCastle without changing which providers the application uses by default.
 */
public class BouncyCastleProviderInitializer {

    /**
     * Used for everything that does not depend on a key from the caller. For those keys the provider must be left out,
     * so that Java can choose one that supports the key, for instance when it is stored in hardware.
     */
    protected static final Provider PROVIDER = new BouncyCastleProvider();

    static {
        // Added last, as a fallback for keys that the other providers do not support. Has no effect if the application
        // has already registered BouncyCastle
        Security.addProvider(PROVIDER);
    }

    protected BouncyCastleProviderInitializer() {}
}
