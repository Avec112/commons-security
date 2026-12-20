package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.avec112.security.crypto.domain.Password;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** OpenSSL and the library must be able to read each other's key files. Skipped if OpenSSL 3 is not installed. */
class OpensslTest {

    private static final Password PASSWORD = new Password("Passord123æøå");

    @TempDir
    private Path directory;

    private Path privateKey;
    private Path passwordFile;

    @BeforeEach
    void setUp() throws Exception {
        boolean available = isOpenssl3Installed();
        if ("true".equals(System.getenv("GITHUB_ACTIONS"))
                && System.getProperty("os.name").equals("Linux")) {
            assertThat(available).as("OpenSSL 3 is installed in CI").isTrue();
        }
        assumeTrue(available);
        privateKey = directory.resolve("private.pem");
        passwordFile = Files.writeString(directory.resolve("password"), PASSWORD.getValue());
    }

    @ParameterizedTest
    @EnumSource(names = {"RSA", "EC", "ED25519"})
    void opensslReadsPrivateKey(KeyAlgorithm algorithm) throws Exception {
        KeyPair keys = generate(algorithm);
        KeyStorageUtil.savePrivateKey(keys.getPrivate(), privateKey);

        String publicKey = openssl("pkey", "-in", privateKey.toString(), "-pubout");

        assertThat(KeyStorageUtil.publicKeyFromPem(publicKey)).isEqualTo(keys.getPublic());
    }

    @ParameterizedTest
    @EnumSource(names = {"RSA", "EC", "ED25519"})
    void opensslReadsEncryptedPrivateKey(KeyAlgorithm algorithm) throws Exception {
        KeyPair keys = generate(algorithm);
        KeyStorageUtil.savePrivateKeyEncrypted(keys.getPrivate(), PASSWORD, privateKey);

        String publicKey = openssl("pkey", "-in", privateKey.toString(), "-passin", "file:" + passwordFile, "-pubout");

        assertThat(KeyStorageUtil.publicKeyFromPem(publicKey)).isEqualTo(keys.getPublic());
    }

    @ParameterizedTest
    @EnumSource(names = {"RSA", "EC", "ED25519"})
    void opensslReadsPublicKey(KeyAlgorithm algorithm) throws Exception {
        KeyPair keys = generate(algorithm);
        Path file = directory.resolve("public.pem");
        KeyStorageUtil.savePublicKey(keys.getPublic(), file);

        String publicKey = openssl("pkey", "-pubin", "-in", file.toString(), "-pubout");

        assertThat(KeyStorageUtil.publicKeyFromPem(publicKey)).isEqualTo(keys.getPublic());
    }

    @ParameterizedTest
    @EnumSource(names = {"RSA", "EC", "ED25519"})
    void libraryReadsKeyEncryptedByOpenssl(KeyAlgorithm algorithm) throws Exception {
        KeyPair keys = generate(algorithm);
        KeyStorageUtil.savePrivateKey(keys.getPrivate(), privateKey);
        Path encrypted = directory.resolve("encrypted.pem");

        openssl(
                "pkcs8",
                "-topk8",
                "-v2",
                "aes-256-cbc",
                "-v2prf",
                "hmacWithSHA256",
                "-in",
                privateKey.toString(),
                "-passout",
                "file:" + passwordFile,
                "-out",
                encrypted.toString());

        assertThat(KeyStorageUtil.loadPrivateKeyEncrypted(encrypted, PASSWORD)).isEqualTo(keys.getPrivate());
    }

    /** macOS has LibreSSL with the same command name, which does not support all the keys. */
    private static boolean isOpenssl3Installed() throws Exception {
        try {
            return openssl("version").startsWith("OpenSSL 3");
        } catch (IOException e) {
            return false; // there is no such program
        }
    }

    private static String openssl(String... arguments) throws Exception {
        List<String> command = new ArrayList<>(List.of("openssl"));
        command.addAll(List.of(arguments));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        process.getOutputStream().close(); // it must not wait for a password
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertThat(process.waitFor()).as(output).isZero();
        return output;
    }

    private static KeyPair generate(KeyAlgorithm algorithm) throws Exception {
        return switch (algorithm) {
            case RSA -> KeyGeneratorUtil.generateRsaKeyPair2048();
            case EC -> KeyGeneratorUtil.generateSecp256r1KeyPair();
            case ED25519 -> KeyGeneratorUtil.generateEd25519KeyPair();
            default -> throw new IllegalArgumentException("Not supported by OpenSSL 3.0: " + algorithm);
        };
    }
}
