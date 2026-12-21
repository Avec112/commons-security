package io.github.avec112.security.internal;

import io.github.avec112.security.crypto.random.RandomUtil;
import java.io.Closeable;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileSystemException;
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
 *
 * <p>The content is written to the disk before the file is moved, and with POSIX the directory as well afterwards, so that
 * the file is also complete after a power failure.</p>
 */
public final class TemporaryFile implements Closeable {

    private static final Set<PosixFilePermission> OWNER_ONLY = PosixFilePermissions.fromString("rw-------");
    private static final long MAX_WAIT_NANOS = TimeUnit.SECONDS.toNanos(1);

    private final Path path;
    private final Path target;
    private final FileChannel channel;
    private final OutputStream out;
    private boolean moved;

    private TemporaryFile(Path target, String prefix, FileAttribute<?>... attributes) throws IOException {
        this.target = target.toAbsolutePath();
        this.path = this.target.resolveSibling(prefix + RandomUtil.randomHex(16) + ".tmp");
        // The content is written through the channel that creates the file. If the file was opened again by name,
        // another
        // user with access to the directory could have replaced it with one that they can read
        Set<OpenOption> options = Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        this.channel = FileChannel.open(path, options, attributes);
        this.out = Channels.newOutputStream(channel);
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
     * Moves the file to the target, and replaces any existing file in one step, so that the old or the new file is always
     * there.
     *
     * @throws java.nio.file.AtomicMoveNotSupportedException if the file system cannot replace the file in one step. The
     *     existing file is then kept
     * @throws IOException if the file cannot be moved
     */
    public void replaceTarget() throws IOException {
        // Without ATOMIC_MOVE, the JDK can delete the existing file first, and then fail to move the new one
        move(() -> Files.move(path, target, StandardCopyOption.ATOMIC_MOVE));
    }

    /**
     * Moves the file to the target, which cannot exist. A file that another program creates at the same moment is kept,
     * except with POSIX on file systems without hard links.
     *
     * @throws FileAlreadyExistsException if the target exists
     * @throws IOException if the file cannot be moved
     */
    public void moveToNewTarget() throws IOException {
        move(() -> {
            if (supportsPosix(target) && createdAsLink()) {
                return;
            }
            // On Windows, this cannot replace a file. With POSIX, the JDK checks that the target does not exist before
            // it
            // renames the file, and a file that is created in between is replaced
            Files.move(path, target);
        });
    }

    /** A hard link is only created if the target does not exist, in one step. */
    private boolean createdAsLink() throws IOException {
        try {
            Files.createLink(target, path);
        } catch (FileAlreadyExistsException e) {
            throw e;
        } catch (UnsupportedOperationException | FileSystemException e) {
            return false; // such as FAT, or a file system that does not allow hard links
        }
        Files.delete(path);
        return true;
    }

    /** Windows does not move a file while another program has it open, which is normally only for a moment. */
    private void move(Move move) throws IOException {
        channel.force(true);
        out.close(); // Windows does not move an open file
        long start = System.nanoTime();
        while (true) {
            try {
                move.run();
                moved = true;
                break;
            } catch (FileSystemException e) {
                if (!mayBeOpenInAnotherProgram(e) || System.nanoTime() - start > MAX_WAIT_NANOS) {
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
        syncDirectory();
    }

    /**
     * If the target is open, Windows gives ERROR_ACCESS_DENIED. If the temporary file is open, such as by a search indexer,
     * it gives ERROR_SHARING_VIOLATION, which the JDK reports as a plain {@code FileSystemException}. The message is
     * translated, so only the class is checked. With POSIX permissions, the access is denied for other reasons, and it does
     * not help to wait.
     */
    private boolean mayBeOpenInAnotherProgram(FileSystemException e) {
        return !supportsPosix(target)
                && (e instanceof AccessDeniedException || e.getClass() == FileSystemException.class);
    }

    /**
     * Writes the new name to the disk. Windows cannot open a directory for this, and some file systems do not support it.
     * The file is already in place, so an exception would wrongly say that it was not saved.
     */
    private void syncDirectory() {
        if (!supportsPosix(target)) {
            return;
        }
        try (FileChannel directory = FileChannel.open(target.getParent(), StandardOpenOption.READ)) {
            directory.force(true);
        } catch (IOException | UnsupportedOperationException e) {
            // The file is saved, but can be missing after a power failure
        }
    }

    /** Deletes the file, unless it has been moved. Another file can have the same name after it was moved. */
    @Override
    public void close() throws IOException {
        try {
            out.close();
        } finally {
            if (!moved) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static boolean supportsPosix(Path path) {
        return path.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    private interface Move {
        void run() throws IOException;
    }
}
