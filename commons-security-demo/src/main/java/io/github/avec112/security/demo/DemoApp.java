package io.github.avec112.security.demo;

import io.github.avec112.security.demo.crypto.CryptoUtilsCommand;
import java.io.InputStream;
import java.nio.file.FileSystemException;
import picocli.CommandLine;

@CommandLine.Command(
        name = "commons-security-demo",
        mixinStandardHelpOptions = true,
        versionProvider = DemoApp.VersionProvider.class,
        description = "Demonstration of commons-security features",
        subcommands = {CryptoUtilsCommand.class})
public class DemoApp implements Runnable {

    public static void main(String[] args) {
        System.exit(commandLine().execute(args));
    }

    static CommandLine commandLine() {
        return new CommandLine(new DemoApp())
                .setCaseInsensitiveEnumValuesAllowed(true)
                .setExecutionExceptionHandler(DemoApp::printError);
    }

    /** Prints only the message, since a stack trace is of little use on the command line. */
    private static int printError(Exception e, CommandLine commandLine, CommandLine.ParseResult parseResult) {
        String message = e.getMessage();
        if (message == null || e instanceof FileSystemException) {
            // The message of a FileSystemException is often only the file name
            message = e.getClass().getSimpleName() + ": " + message;
        }
        commandLine.getErr().println(commandLine.getColorScheme().errorText(message));
        return commandLine.getCommandSpec().exitCodeOnExecutionException();
    }

    @Override
    public void run() {
        new CommandLine(this).usage(System.out);
    }

    static class VersionProvider implements CommandLine.IVersionProvider {
        @Override
        public String[] getVersion() {
            try (InputStream in = getClass().getResourceAsStream("/version.txt")) {
                if (in == null) {
                    return new String[] {"Unknown (version.txt not found)"};
                }
                return new String[] {new String(in.readAllBytes()).trim()};
            } catch (Exception e) {
                return new String[] {"Unknown (" + e.getClass().getSimpleName() + ": " + e.getMessage() + ")"};
            }
        }
    }
}
