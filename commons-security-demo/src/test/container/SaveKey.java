import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.KeyStorageUtil;
import java.nio.file.Path;

/** Saves a new key, and prints "saved" or the exception. Used by two-users.sh. */
class SaveKey {

    public static void main(String[] args) {
        Path file = Path.of(args[1]);
        try {
            switch (args[0]) {
                case "public" ->
                    KeyStorageUtil.savePublicKey(
                            KeyGeneratorUtil.generateEd25519KeyPair().getPublic(), file);
                case "secret" -> KeyStorageUtil.saveAesKey(KeyGeneratorUtil.generateAesKey(), file);
                default -> throw new IllegalArgumentException(args[0]);
            }
            System.out.println("saved");
        } catch (Exception e) {
            System.out.println(e);
        }
    }
}
