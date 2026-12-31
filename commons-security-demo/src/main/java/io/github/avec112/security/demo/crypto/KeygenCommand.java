package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.crypto.rsa.RsaKeySize;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Mixin;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Option;
import picocli.CommandLine.ParameterException;
import picocli.CommandLine.Spec;

/** Demonstrates key generation and key storage from commons-security-core. */
@Command(
        name = "keygen",
        description = "Generates a key pair and saves it as PEM files.",
        mixinStandardHelpOptions = true)
public class KeygenCommand implements Callable<Integer> {
    @Spec
    private CommandSpec spec;

    @Option(
            names = {"--algorithm", "-a"},
            required = true,
            description =
                    "Valid values: ${COMPLETION-CANDIDATES}. RSA is used for rsa and hybrid encryption, EC for ecies, X_WING for pq (post-quantum) encryption, and all of them except X_WING for signatures. ML_DSA_65_ED25519 and ML_DSA_87 are for post-quantum signatures. X_WING and ML_DSA_65_ED25519 are recommended for new keys.")
    private KeyAlgorithm algorithm;

    @Option(
            names = {"--size"},
            description = "RSA key size in bits: 2048, 3072 (default) or 4096.")
    private Integer size;

    @Option(
            names = {"--curve"},
            description =
                    "EC curve: secp256r1, secp384r1 (default) or secp521r1. The default can change in a later version.")
    private EccCurve curve;

    @Option(
            names = {"--private-key"},
            required = true,
            description = "File to save the private key to. Cannot exist.")
    private Path privateKey;

    @Option(
            names = {"--public-key"},
            required = true,
            description = "File to save the public key to. Cannot exist.")
    private Path publicKey;

    @Mixin
    private OptionalPasswordOption password;

    @Override
    public Integer call() throws Exception {
        if (size != null && algorithm != KeyAlgorithm.RSA) {
            throw new ParameterException(spec.commandLine(), "--size can only be used with RSA");
        }
        if (curve != null && algorithm != KeyAlgorithm.EC) {
            throw new ParameterException(spec.commandLine(), "--curve can only be used with EC");
        }
        if (isSameFile(privateKey, publicKey)) {
            throw new ParameterException(spec.commandLine(), "--private-key and --public-key cannot be the same file");
        }
        OutputFile.requireNew(privateKey);
        OutputFile.requireNew(publicKey);

        KeyPair keyPair = generate();
        if (password.isGiven()) {
            KeyStorageUtil.savePrivateKeyEncrypted(keyPair.getPrivate(), password.toPassword(), privateKey);
        } else {
            KeyStorageUtil.savePrivateKey(keyPair.getPrivate(), privateKey);
        }
        savePublicKey(keyPair.getPublic());

        if (!password.isGiven()) {
            spec.commandLine()
                    .getErr()
                    .println("Warning: the private key is not encrypted. Use --password to encrypt it.");
        }

        KeyStorageUtil.KeyMetadata metadata = KeyStorageUtil.getKeyMetadata(keyPair.getPublic());
        // The size of post-quantum keys is not given as a number of bits
        String bits =
                metadata.getKeySize().isPresent() ? ", " + metadata.getKeySize().getAsInt() + " bits" : "";
        spec.commandLine()
                .getOut()
                .println("Generated: " + metadata.getAlgorithm().getAlgorithmName() + bits);
        return 0;
    }

    private static boolean isSameFile(Path first, Path second) {
        return first.toAbsolutePath().normalize().equals(second.toAbsolutePath().normalize());
    }

    /** Deletes the private key, which this command has just saved, if the public key cannot be saved. */
    private void savePublicKey(PublicKey key) throws IOException {
        try {
            KeyStorageUtil.savePublicKey(key, publicKey);
        } catch (IOException | RuntimeException e) {
            try {
                Files.deleteIfExists(privateKey.toRealPath()); // the key and not a link to it
            } catch (IOException notDeleted) {
                e.addSuppressed(notDeleted);
            }
            throw e;
        }
    }

    @SuppressWarnings("deprecation") // Ed25519 is for those who require it
    private KeyPair generate() throws Exception {
        return switch (algorithm) {
            case RSA ->
                size == null
                        ? KeyGeneratorUtil.generateRsaKeyPair()
                        : KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.ofBits(size));
            case EC -> curve == null ? KeyGeneratorUtil.generateEcKeyPair() : KeyGeneratorUtil.generateEcKeyPair(curve);
            case ED25519 -> KeyGeneratorUtil.generateEd25519KeyPair();
            case X_WING -> KeyGeneratorUtil.generateXWingKeyPair();
            case ML_DSA_65_ED25519 -> KeyGeneratorUtil.generateMlDsa65Ed25519KeyPair();
            case ML_DSA_87 -> KeyGeneratorUtil.generateMlDsa87KeyPair();
        };
    }
}
