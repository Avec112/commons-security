package io.github.avec112.security.crypto;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.avec112.security.crypto.domain.Password;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.GroupPrincipal;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import javax.crypto.SecretKey;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Files with secret keys must only be readable by the owner, and existing files must be replaced safely. */
class KeyFilePermissionsTest {

    private static final Password PASSWORD = new Password("password");

    @TempDir
    private Path directory;

    private Path file;

    @BeforeEach
    void setUp() {
        assumeTrue(directory.getFileSystem().supportedFileAttributeViews().contains("posix"));
        file = directory.resolve("key");
    }

    @Test
    void privateKey() throws Exception {
        KeyStorageUtil.savePrivateKey(keyPair().getPrivate(), file, StandardCopyOption.REPLACE_EXISTING);

        assertOnlyOwnerHasAccess();
    }

    @Test
    void encryptedPrivateKey() throws Exception {
        KeyStorageUtil.savePrivateKeyEncrypted(
                keyPair().getPrivate(), PASSWORD, file, StandardCopyOption.REPLACE_EXISTING);

        assertOnlyOwnerHasAccess();
    }

    @Test
    void aesKey() throws Exception {
        KeyStorageUtil.saveAesKey(KeyGeneratorUtil.generateAesKey(), file, StandardCopyOption.REPLACE_EXISTING);

        assertOnlyOwnerHasAccess();
    }

    @Test
    void encryptedAesKey() throws Exception {
        KeyStorageUtil.saveAesKeyEncrypted(
                KeyGeneratorUtil.generateAesKey(), PASSWORD, file, StandardCopyOption.REPLACE_EXISTING);

        assertOnlyOwnerHasAccess();
    }

    @Test
    void replacesAnExistingFileThatOthersCanRead() throws Exception {
        Files.writeString(file, "a longer text than the key, which must be gone afterwards");
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        KeyStorageUtil.saveAesKey(key, file, StandardCopyOption.REPLACE_EXISTING);

        assertOnlyOwnerHasAccess();
        assertThat(KeyStorageUtil.loadAesKey(file)).isEqualTo(key);
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files).containsExactly(file);
        }
    }

    /** If the old file was deleted first, the key would be lost if the process stopped before the new one was in place. */
    @Test
    void theFileAlwaysExistsWhileItIsReplaced() throws Exception {
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        KeyStorageUtil.saveAesKey(key, file, StandardCopyOption.REPLACE_EXISTING);

        CompletableFuture<Void> replacements = CompletableFuture.runAsync(() -> {
            try {
                for (int i = 0; i < 2000; i++) {
                    KeyStorageUtil.saveAesKey(key, file, StandardCopyOption.REPLACE_EXISTING);
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        boolean alwaysExists = true;
        while (!replacements.isDone()) {
            alwaysExists &= Files.exists(file);
        }

        replacements.join();
        assertThat(alwaysExists).isTrue();
    }

    @Test
    void keepsASymbolicLink() throws Exception {
        Files.writeString(file, "old");
        Path link = Files.createSymbolicLink(directory.resolve("link"), file);
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        KeyStorageUtil.saveAesKey(key, link, StandardCopyOption.REPLACE_EXISTING);

        assertThat(link).isSymbolicLink();
        assertThat(KeyStorageUtil.loadAesKey(file)).isEqualTo(key);
        assertOnlyOwnerHasAccess();
    }

    @ParameterizedTest
    @ValueSource(strings = {"absolute", "relative", "chain"})
    void createsTheFileThatASymbolicLinkPointsTo(String type) throws Exception {
        Path target = Files.createDirectory(directory.resolve("volume")).resolve("key"); // does not exist yet
        Path link = directory.resolve("link");
        switch (type) {
            case "absolute" -> Files.createSymbolicLink(link, target);
            case "relative" -> Files.createSymbolicLink(link, Path.of("volume", "key"));
            default -> {
                Files.createSymbolicLink(directory.resolve("volume/next"), Path.of("key"));
                Files.createSymbolicLink(link, Path.of("volume", "next"));
            }
        }
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        KeyStorageUtil.saveAesKey(key, link, StandardCopyOption.REPLACE_EXISTING);

        assertThat(link).isSymbolicLink();
        assertThat(target).isRegularFile();
        assertThat(KeyStorageUtil.loadAesKey(target)).isEqualTo(key);
    }

    @Test
    void rejectsALoopOfSymbolicLinks() throws Exception {
        Path first = directory.resolve("first");
        Path second = Files.createSymbolicLink(directory.resolve("second"), first);
        Files.createSymbolicLink(first, second);
        SecretKey key = KeyGeneratorUtil.generateAesKey();

        assertThatThrownBy(() -> KeyStorageUtil.saveAesKey(key, first, StandardCopyOption.REPLACE_EXISTING))
                .isInstanceOf(IOException.class);

        assertThat(first).isSymbolicLink();
        assertThat(second).isSymbolicLink();
    }

    /**
     * Another user with write access to the directory replaces the temporary file with one that they can read. This is a
     * race, so it is repeated. The attacker does not always win within the time, so a pass does not prove that the code is
     * correct, but a failure is always an error.
     */
    @Test
    void theKeyIsNotWrittenToAFileMadeByOthers() throws Exception {
        Path keys = Files.createDirectory(directory.resolve("keys"));
        Path attacker = Files.createDirectory(directory.resolve("attacker"));
        SecretKey key = KeyGeneratorUtil.generateAesKey();
        AtomicBoolean stop = new AtomicBoolean();

        CompletableFuture<Boolean> attack =
                CompletableFuture.supplyAsync(() -> replaceTemporaryFile(keys, attacker, stop));
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (!attack.isDone() && System.nanoTime() < end) {
            try {
                KeyStorageUtil.saveAesKey(key, keys.resolve("aes.key"), StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                // The attacker can always prevent the key from being saved
            }
        }
        stop.set(true);

        assertThat(attack.get(30, TimeUnit.SECONDS))
                .as("the key is in a file made by the attacker")
                .isFalse();
    }

    /** Returns true as soon as the key has been written to a file that was made here. */
    private static boolean replaceTemporaryFile(Path keys, Path attacker, AtomicBoolean stop) {
        try {
            while (!stop.get()) {
                Path open = Files.createTempFile(attacker, "open", null); // the attacker keeps access through this name
                File link = attacker.resolve("link").toFile();
                Files.deleteIfExists(link.toPath());
                Files.createLink(link.toPath(), open);
                boolean replaced = false;
                while (!replaced && !stop.get()) {
                    for (String name : keys.toFile().list()) {
                        replaced |= name.startsWith(".key") && link.renameTo(new File(keys.toFile(), name));
                    }
                }
                long end = System.nanoTime() + 200_000;
                while (System.nanoTime() < end) {
                    Thread.onSpinWait(); // the key is written now, if the file was replaced in time
                }
                if (Files.size(open) > 0) {
                    return true;
                }
                Files.delete(open);
            }
            return false;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Test
    void publicKeyFileIsAlwaysCompleteWhileItIsReplaced() throws Exception {
        PublicKey first = keyPair().getPublic();
        PublicKey second = keyPair().getPublic();
        KeyStorageUtil.savePublicKey(first, file, StandardCopyOption.REPLACE_EXISTING);

        CompletableFuture<Void> replacements = CompletableFuture.runAsync(() -> {
            try {
                for (int i = 0; i < 2000; i++) {
                    KeyStorageUtil.savePublicKey(
                            i % 2 == 0 ? second : first, file, StandardCopyOption.REPLACE_EXISTING);
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });
        Set<String> contents = new HashSet<>();
        while (!replacements.isDone()) {
            contents.add(Files.readString(file));
        }

        replacements.join();
        assertThat(contents).isSubsetOf(KeyStorageUtil.publicKeyToPem(first), KeyStorageUtil.publicKeyToPem(second));
        try (Stream<Path> files = Files.list(directory)) {
            assertThat(files).containsExactly(file);
        }
    }

    /** Group write is normally not given to new files, so this is not the same as the default. */
    @ParameterizedTest
    @ValueSource(strings = {"rw-rw-r--", "rw-------"})
    void keepsThePermissionsOfAnExistingPublicKey(String permissions) throws Exception {
        Files.writeString(file, "old");
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(permissions));

        KeyStorageUtil.savePublicKey(keyPair().getPublic(), file, StandardCopyOption.REPLACE_EXISTING);

        assertThat(permissionsOf(file)).isEqualTo(permissions);
    }

    /** Otherwise the permissions of the group would apply to another group. Skipped if the user only has one group. */
    @Test
    void keepsTheGroupOfAnExistingPublicKey() throws Exception {
        Files.writeString(file, "old");
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-rw----"));
        PosixFileAttributeView view = Files.getFileAttributeView(file, PosixFileAttributeView.class);
        Process process = new ProcessBuilder("id", "-G").start();
        String[] groups =
                new String(process.getInputStream().readAllBytes()).trim().split(" ");
        GroupPrincipal original = view.readAttributes().group();
        GroupPrincipal group = original;
        for (String id : groups) {
            GroupPrincipal candidate =
                    file.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByGroupName(id);
            group = candidate.equals(original) ? group : candidate;
        }
        assumeTrue(!group.equals(original));
        view.setGroup(group);

        KeyStorageUtil.savePublicKey(keyPair().getPublic(), file, StandardCopyOption.REPLACE_EXISTING);

        PosixFileAttributes attributes = Files.readAttributes(file, PosixFileAttributes.class);
        assertThat(attributes.group()).isEqualTo(group);
        assertThat(PosixFilePermissions.toString(attributes.permissions())).isEqualTo("rw-rw----");
    }

    @Test
    void newPublicKeyHasTheDefaultPermissions() throws Exception {
        Path other = Files.createFile(directory.resolve("other"));

        KeyStorageUtil.savePublicKey(keyPair().getPublic(), file, StandardCopyOption.REPLACE_EXISTING);

        assertThat(permissionsOf(file)).isEqualTo(permissionsOf(other));
    }

    @Test
    void publicKeyKeepsASymbolicLink() throws Exception {
        Path link = Files.createSymbolicLink(directory.resolve("link"), file);
        PublicKey key = keyPair().getPublic();

        KeyStorageUtil.savePublicKey(key, link, StandardCopyOption.REPLACE_EXISTING); // creates the file
        KeyStorageUtil.savePublicKey(key, link, StandardCopyOption.REPLACE_EXISTING); // replaces it

        assertThat(link).isSymbolicLink();
        assertThat(KeyStorageUtil.loadPublicKey(file)).isEqualTo(key);
    }

    private void assertOnlyOwnerHasAccess() throws IOException {
        assertThat(permissionsOf(file)).isEqualTo("rw-------");
    }

    private static String permissionsOf(Path path) throws IOException {
        return PosixFilePermissions.toString(Files.getPosixFilePermissions(path));
    }

    private static KeyPair keyPair() throws Exception {
        return KeyGeneratorUtil.generateEd25519KeyPair();
    }
}
