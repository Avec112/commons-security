package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.crypto.rsa.RsaKeySize;
import java.nio.file.Path;
import java.security.KeyPair;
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
                    "Valid values: ${COMPLETION-CANDIDATES}. RSA is used for rsa and hybrid encryption, EC for ecies, and all of them for signatures.")
    private KeyAlgorithm algorithm;

    @Option(
            names = {"--size"},
            description = "RSA key size in bits: 2048, 3072 (default) or 4096.")
    private Integer size;

    @Option(
            names = {"--curve"},
            description = "EC curve: secp256r1 (default), secp384r1 or secp521r1.")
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
        OutputFile.requireNew(privateKey);
        OutputFile.requireNew(publicKey);

        KeyPair keyPair = generate();
        if (password.isGiven()) {
            KeyStorageUtil.savePrivateKeyEncrypted(keyPair.getPrivate(), password.toPassword(), privateKey);
        } else {
            KeyStorageUtil.savePrivateKey(keyPair.getPrivate(), privateKey);
            spec.commandLine()
                    .getErr()
                    .println("Warning: the private key is not encrypted. Use --password to encrypt it.");
        }
        KeyStorageUtil.savePublicKey(keyPair.getPublic(), publicKey);

        KeyStorageUtil.KeyMetadata metadata = KeyStorageUtil.getKeyMetadata(keyPair);
        spec.commandLine().getOut().printf("Generated: %s, %d bits%n", metadata.getAlgorithm(), metadata.getKeySize());
        return 0;
    }

    private KeyPair generate() throws Exception {
        return switch (algorithm) {
            case RSA ->
                size == null
                        ? KeyGeneratorUtil.generateRsaKeyPair()
                        : KeyGeneratorUtil.generateRsaKeyPair(RsaKeySize.getKeySize(size));
            case EC -> curve == null ? KeyGeneratorUtil.generateEcKeyPair() : KeyGeneratorUtil.generateEcKeyPair(curve);
            case ED25519 -> KeyGeneratorUtil.generateEd25519KeyPair();
        };
    }
}
