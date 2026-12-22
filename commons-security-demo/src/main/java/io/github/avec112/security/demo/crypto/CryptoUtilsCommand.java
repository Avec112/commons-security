package io.github.avec112.security.demo.crypto;

import picocli.CommandLine;

@CommandLine.Command(
        name = "crypto",
        description = "Demonstrates commons-security cryptography features",
        mixinStandardHelpOptions = true,
        subcommands = {
            AesEncryptCommand.class,
            AesDecryptCommand.class,
            AesKeyIdCommand.class,
            KeygenCommand.class,
            SecretKeygenCommand.class,
            HybridEncryptCommand.class,
            HybridDecryptCommand.class,
            HmacCommand.class,
            HmacVerifyCommand.class,
            SignCommand.class,
            VerifyCommand.class,
            PasswordCommand.class,
            ShamirCommand.class,
            EciesEncryptCommand.class,
            EciesDecryptCommand.class,
            PqEncryptCommand.class,
            PqDecryptCommand.class,
            RsaEncryptCommand.class,
            RsaDecryptCommand.class,
            DigestCommand.class
        })
public class CryptoUtilsCommand implements Runnable {

    @Override
    public void run() {
        // show auto-generated help when no subcommand is provided
        new picocli.CommandLine(this).usage(System.out);
    }
}
