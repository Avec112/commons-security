package io.github.avec112.security.demo.crypto;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.KeyAlgorithm;
import io.github.avec112.security.crypto.KeyStorageUtil;
import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.ecc.EccCurve;
import io.github.avec112.security.demo.CliResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class KeygenCommandTest {

    @TempDir
    Path directory;

    private Path privateKey;
    private Path publicKey;

    @BeforeEach
    void setUp() {
        privateKey = directory.resolve("private.pem");
        publicKey = directory.resolve("public.pem");
    }

    @ParameterizedTest
    @EnumSource(KeyAlgorithm.class)
    void savesEncryptedPrivateKeyAndPublicKey(KeyAlgorithm algorithm) throws Exception {
        CliResult result = keygen("--algorithm", algorithm.name(), "--password", "pass");

        assertThat(result.exitCode()).as(result.err()).isZero();
        assertThat(KeyStorageUtil.loadPrivateKeyEncrypted(privateKey, new Password("pass"), algorithm))
                .isNotNull();
        assertThat(KeyStorageUtil.loadPublicKey(publicKey, algorithm)).isNotNull();
    }

    @Test
    void printsTheSizeOnlyWhenItIsKnown() {
        assertThat(TestKeys.keygen(directory, "ed25519").out()).isEqualTo("Generated: Ed25519, 256 bits");
        assertThat(TestKeys.keygen(directory, "x_wing").out()).isEqualTo("Generated: X-WING");
    }

    /** The post-quantum algorithms are named, so they must stay the same in every version. */
    @ParameterizedTest
    @EnumSource(
            value = KeyAlgorithm.class,
            names = {"X_WING", "ML_DSA_65_ED25519", "ML_DSA_87"})
    void generatesThePostQuantumAlgorithmThatIsNamed(KeyAlgorithm algorithm) {
        assertThat(keygen("--algorithm", algorithm.name(), "--password", "pass").out())
                .isEqualTo("Generated: " + algorithm.getAlgorithmName());
    }

    @Test
    void warnsWhenThePrivateKeyIsNotEncrypted() throws Exception {
        CliResult result = keygen("--algorithm", "ed25519");

        assertThat(result.err()).contains("not encrypted");
        assertThat(KeyStorageUtil.loadPrivateKey(privateKey, KeyAlgorithm.ED25519))
                .isNotNull();
    }

    @Test
    void usesTheGivenRsaKeySize() throws Exception {
        keygen("--algorithm", "rsa", "--size", "2048", "--password", "pass");

        RSAPublicKey key = (RSAPublicKey) KeyStorageUtil.loadPublicKey(publicKey, KeyAlgorithm.RSA);
        assertThat(key.getModulus().bitLength()).isEqualTo(2048);
    }

    @ParameterizedTest
    @EnumSource(EccCurve.class)
    void usesTheGivenCurve(EccCurve curve) throws Exception {
        keygen("--algorithm", "ec", "--curve", curve.name(), "--password", "pass");

        assertThat(curveSize()).isEqualTo(curve.getKeySize());
    }

    @Test
    void usesP384WhenTheCurveIsNotGiven() throws Exception {
        keygen("--algorithm", "ec", "--password", "pass");

        assertThat(curveSize()).isEqualTo(384);
    }

    @Test
    void rejectsSizeForOtherAlgorithmsThanRsa() {
        CliResult result = keygen("--algorithm", "ed25519", "--size", "2048");

        assertThat(result.exitCode()).isEqualTo(2);
        assertThat(result.err()).contains("--size can only be used with RSA");
        assertThat(privateKey).doesNotExist();
    }

    @Test
    void rejectsCurveForOtherAlgorithmsThanEc() {
        CliResult result = keygen("--algorithm", "rsa", "--curve", "secp384r1");

        assertThat(result.exitCode()).isEqualTo(2);
        assertThat(result.err()).contains("--curve can only be used with EC");
    }

    @Test
    void doesNotOverwriteAnExistingKey() throws Exception {
        Files.writeString(privateKey, "existing");

        CliResult result = keygen("--algorithm", "ed25519", "--password", "pass");

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(result.err()).contains("already exists");
        assertThat(privateKey).hasContent("existing");
        assertThat(publicKey).doesNotExist();
    }

    @Test
    void rejectsTheSameFileForBothKeys() {
        publicKey = directory.resolve("other").resolve("..").resolve("private.pem");

        CliResult result = keygen("--algorithm", "ed25519", "--password", "pass");

        assertThat(result.exitCode()).isEqualTo(2);
        assertThat(result.err()).contains("cannot be the same file");
        assertThat(directory).isEmptyDirectory();
    }

    /** Also when it is not encrypted. The user is then not warned about a file that does not exist. */
    @Test
    void doesNotLeaveAPrivateKeyWithoutItsPublicKey() {
        publicKey = directory.resolve("missing").resolve("public.pem");

        CliResult encrypted = keygen("--algorithm", "ed25519", "--password", "pass");
        CliResult unencrypted = keygen("--algorithm", "ed25519");

        assertThat(encrypted.exitCode()).isEqualTo(1);
        assertThat(unencrypted.exitCode()).isEqualTo(1);
        assertThat(unencrypted.err()).doesNotContain("Warning");
        assertThat(directory).isEmptyDirectory();
    }

    /** The key is saved where the link points, so that is the file that must be deleted. */
    @Test
    @DisabledOnOs(OS.WINDOWS) // links need extra rights there
    void deletesThePrivateKeyBehindALink() throws Exception {
        Path target = directory.resolve("target.pem");
        Files.createSymbolicLink(privateKey, target);
        publicKey = directory.resolve("missing").resolve("public.pem");

        CliResult result = keygen("--algorithm", "ed25519", "--password", "pass");

        assertThat(result.exitCode()).isEqualTo(1);
        assertThat(target).doesNotExist();
    }

    private int curveSize() throws Exception {
        ECPublicKey key = (ECPublicKey) KeyStorageUtil.loadPublicKey(publicKey, KeyAlgorithm.EC);
        return key.getParams().getOrder().bitLength();
    }

    private CliResult keygen(String... options) {
        List<String> args = new ArrayList<>(List.of(
                "crypto", "keygen", "--private-key", privateKey.toString(), "--public-key", publicKey.toString()));
        args.addAll(List.of(options));
        return CliResult.run(args.toArray(String[]::new));
    }
}
