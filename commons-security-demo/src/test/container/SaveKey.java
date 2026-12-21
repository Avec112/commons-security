import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

/**
 * Saves a new key, and prints "saved" or the exception. Used by two-users.sh. An existing file is replaced, to check who
 * can replace it, unless the third argument is "new".
 */
class SaveKey {

    public static void main(String[] args) {
        Path file = Path.of(args[1]);
        StandardCopyOption[] options = args.length > 2 && args[2].equals("new")
                ? new StandardCopyOption[0]
                : new StandardCopyOption[] {StandardCopyOption.REPLACE_EXISTING};
        try {
            switch (args[0]) {
                case "public" ->
                    KeyStorageUtil.savePublicKey(
                            KeyGeneratorUtil.generateEd25519KeyPair().getPublic(), file, options);
                case "secret" -> KeyStorageUtil.saveAesKey(KeyGeneratorUtil.generateAesKey(), file, options);
                default -> throw new IllegalArgumentException(args[0]);
            }
            System.out.println("saved");
        } catch (Exception e) {
            System.out.println(e);
        }
    }
}
