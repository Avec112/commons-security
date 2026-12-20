package io.github.avec112.security.demo.crypto;

import io.github.avec112.security.encoding.EncodingUtil;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.ParameterException;

/** Reads options with Base64 encoded values. */
final class Base64Option {

    private Base64Option() {}

    static byte[] decode(CommandSpec spec, String name, String value) {
        try {
            return EncodingUtil.base64Decode(value);
        } catch (IllegalArgumentException e) {
            throw new ParameterException(spec.commandLine(), name + " is not valid Base64", e);
        }
    }
}
