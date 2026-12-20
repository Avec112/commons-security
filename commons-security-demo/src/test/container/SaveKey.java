import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/** Saves a new key, and prints "saved" or the exception. Used by two-users.sh. */
class SaveKey {

    /** The script saves over existing files, to check who can replace them. */
    private static final StandardCopyOption REPLACE = StandardCopyOption.REPLACE_EXISTING;

    public static void main(String[] args) {
        Path file = Path.of(args[1]);
        try {
            switch (args[0]) {
                case "public" ->
                    KeyStorageUtil.savePublicKey(
                            KeyGeneratorUtil.generateEd25519KeyPair().getPublic(), file, REPLACE);
                case "secret" -> KeyStorageUtil.saveAesKey(KeyGeneratorUtil.generateAesKey(), file, REPLACE);
                default -> throw new IllegalArgumentException(args[0]);
            }
            System.out.println("saved");
        } catch (Exception e) {
            System.out.println(e);
        }
    }
}
