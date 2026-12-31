package io.github.avec112.security.demo;

import java.security.SecureRandom;
import java.security.Security;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.platform.launcher.LauncherSession;
import org.junit.platform.launcher.LauncherSessionListener;

/** Registers BouncyCastle as the first provider before any test starts, if {@code test.bouncyCastleFirst} is true. */
public class ProviderOrderListener implements LauncherSessionListener {

    @Override
    public void launcherSessionOpened(LauncherSession session) {
        boolean first = Boolean.getBoolean("test.bouncyCastleFirst");
        if (first) {
            Security.insertProviderAt(new BouncyCastleProvider(), 1);
            // The JDK can throw ConcurrentModificationException if the first ones are made by several threads
            for (int i = 0; i < 3; i++) {
                new SecureRandom().nextInt();
            }
        }
        System.out.println("Provider order: BouncyCastle is " + (first ? "first" : "last"));
    }
}
