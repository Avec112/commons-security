package io.github.avec112.security.internal;

import io.github.avec112.security.crypto.random.RandomUtil;
import java.io.Closeable;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * A new file in the same directory as the target, which is moved to the target when it is complete. It is deleted when it is
 * closed, unless it has been moved.
 */
public final class TemporaryFile implements Closeable {

    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");
    private static final long MAX_WAIT_NANOS = TimeUnit.SECONDS.toNanos(1);

    private final Path path;
    private final Path target;
    private final OutputStream out;

    private TemporaryFile(Path target, String prefix, FileAttribute<?>... attributes) throws IOException {
        this.target = target.toAbsolutePath();
        this.path = this.target.resolveSibling(prefix + RandomUtil.randomHex(16) + ".tmp");
        // The content is written through the channel that creates the file. If the file was opened again by name,
        // another
        // user with access to the directory could have replaced it with one that they can read
        Set<OpenOption> options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        this.out = Channels.newOutputStream(Files.newByteChannel(path, options, attributes));
    }

    /**
     * Creates a file that only the owner has access to. The content is then never in a file that others can read, as it
     * would be if the permissions were changed afterwards. Without POSIX permissions, they are inherited from the directory.
     *
     * @param target where the file is moved when it is complete. Symbolic links are not followed
     * @param prefix start of the name
     * @return the file, which must be closed
     * @throws IOException if the file cannot be created
     */
    public static TemporaryFile forOwner(Path target, String prefix) throws IOException {
        return supportsPosix(target)
                ? new TemporaryFile(target, prefix, PosixFilePermissions.asFileAttribute(OWNER_ONLY))
                : new TemporaryFile(target, prefix);
    }

    /**
     * Creates a file with the default permissions for new files.
     *
     * @param target where the file is moved when it is complete. Symbolic links are not followed
     * @param prefix start of the name
     * @return the file, which must be closed
     * @throws IOException if the file cannot be created
     */
    public static TemporaryFile withDefaultPermissions(Path target, String prefix) throws IOException {
        return new TemporaryFile(target, prefix);
    }

    /**
     * Returns the stream to write the content to.
     *
     * @return the stream, which is closed when the file is moved or closed
     */
    public OutputStream out() {
        return out;
    }

    /**
     * Gives the file the same POSIX permissions and group as the target, if it exists.
     *
     * @throws IOException if they cannot be changed
     */
    public void copyPermissionsOfTarget() throws IOException {
        if (!supportsPosix(target) || !Files.exists(target)) {
            return;
        }
        PosixFileAttributes existing = Files.readAttributes(target, PosixFileAttributes.class);
        // Links are not followed, so that the permissions of another file cannot be changed
        PosixFileAttributeView view =
                Files.getFileAttributeView(path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        // The group first, so that the permissions are never given to another group
        if (!existing.group().equals(view.readAttributes().group())) {
            view.setGroup(existing.group());
        }
        if (!existing.permissions().equals(view.readAttributes().permissions())) {
            view.setPermissions(existing.permissions());
        }
    }

    /**
     * Moves the file to the target, and replaces any existing file. There is always a complete file at the target, also if
     * the process stops, when the file system supports it.
     *
     * @throws IOException if the file cannot be moved
     */
    public void replaceTarget() throws IOException {
        move(() -> {
            try {
                Files.move(path, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(path, target, StandardCopyOption.REPLACE_EXISTING);
            }
        });
    }

    /**
     * Moves the file to the target, which cannot exist. With POSIX, a file that another program creates at the same moment
     * can still be replaced, since the check and the move are two operations.
     *
     * @throws java.nio.file.FileAlreadyExistsException if the target exists
     * @throws IOException if the file cannot be moved
     */
    public void moveToNewTarget() throws IOException {
        move(() -> Files.move(path, target));
    }

    /**
     * Windows denies access while another program has the file open, which is normally only for a moment. With POSIX
     * permissions, the access is denied for other reasons, and it does not help to wait.
     */
    private void move(Move move) throws IOException {
        out.close(); // Windows does not move an open file
        long start = System.nanoTime();
        while (true) {
            try {
                move.run();
                return;
            } catch (AccessDeniedException e) {
                if (supportsPosix(target) || System.nanoTime() - start > MAX_WAIT_NANOS) {
                    throw e;
                }
                try {
                    Thread.sleep(10);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
            }
        }
    }

    /** Deletes the file, unless it has been moved. */
    @Override
    public void close() throws IOException {
        try {
            out.close();
        } finally {
            Files.deleteIfExists(path);
        }
    }

    private static boolean supportsPosix(Path path) {
        return path.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    private interface Move {
        void run() throws IOException;
    }
}
