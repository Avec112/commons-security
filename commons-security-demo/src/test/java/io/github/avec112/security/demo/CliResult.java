package io.github.avec112.security.demo;

import java.io.PrintWriter;
import java.io.StringWriter;
import picocli.CommandLine;

/** The outcome of running the demo with the given arguments. */
public record CliResult(int exitCode, String out, String err) {

    public static CliResult run(String... args) {
        StringWriter out = new StringWriter();
        StringWriter err = new StringWriter();
        CommandLine commandLine = DemoApp.commandLine();
        commandLine.setOut(new PrintWriter(out, true));
        commandLine.setErr(new PrintWriter(err, true));
        int exitCode = commandLine.execute(args);
        return new CliResult(exitCode, out.toString().strip(), err.toString().strip());
    }

    /** Returns the output after a label, such as "Encrypted: ". */
    public String valueOf(String label) {
        return out.lines()
                .filter(line -> line.startsWith(label + ": "))
                .map(line -> line.substring(label.length() + 2))
                .findFirst()
                .orElseThrow(() -> new AssertionError("No '" + label + "' in output: " + out + err));
    }
}
