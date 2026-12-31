# commons-security-demo

> Command-line demo application for [commons-security](https://github.com/avec112/commons-security)

This is a lightweight **CLI showcase** built with [Picocli](https://picocli.info) that demonstrates selected cryptographic features provided by the `commons-security-core` library.

It can be used both as a reference implementation and as a local testing tool for encryption, hashing, and related functionality.

---

## Build

The demo is a separate Maven module under the main `commons-security` project.

To build only the demo (and its dependencies):

```bash
mvn clean package -pl commons-security-demo -am
```

This produces a self-contained **runnable JAR** under:

```
commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar
```

The JAR already includes all dependencies (via Maven Shade).

---

## Run

Run the demo application directly from the command line:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar [COMMAND] [OPTIONS]
```

### Examples

Encrypt a simple text using AES-GCM:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto aes-encrypt --text "A message" --password
```

The demo asks for the password, so it does not end up in the shell history. For scripts, the value can be given directly: `--password "Password123"`.

Example output:

```
Encrypted: v1.256.Q4F1mtD/tDnd88K0NpocRV+nLE3a6Ipz2bnounaTtXty4KFgCq2ENyyA3SJFSDr9ABAz6Yc=
```

Encrypt for the owner of an RSA key. The private key is encrypted with a password:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto keygen --algorithm rsa --private-key rsa.pem --public-key rsa.pub.pem --password
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto hybrid-encrypt --text "A message" --public-key rsa.pub.pem > message.json
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto hybrid-decrypt --in message.json --private-key rsa.pem --password
```

Sign and verify with ML-DSA-65 and Ed25519, the recommended type of key for new signatures. The signature is long, 3373 bytes. With `ec` or `rsa` as the algorithm, the same commands sign for those who do not support it:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto keygen --algorithm ml_dsa_65_ed25519 --private-key sign.pem --public-key sign.pub.pem --password
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto sign --text "A message" --private-key sign.pem --password
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto verify --text "A message" --signature "<signature>" --public-key sign.pub.pem
```

Encrypt so that the text is also protected against quantum computers. This is the recommended way to encrypt for someone else:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto keygen --algorithm x_wing --private-key pq.pem --public-key pq.pub.pem --password
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto pq-encrypt --text "A message" --public-key pq.pub.pem
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto pq-decrypt --cipher "<encrypted>" --private-key pq.pem --password
```

Split a secret into five shares, where any three recreate it:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto shamir split --secret --shares 5 --threshold 3
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto shamir combine "<share 1>" "<share 2>" "<share 3>"
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto shamir info "<share 1>"
```

Encrypt each share with a recovery code, which is short enough to write on paper. Each line has a code and the encrypted share:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto shamir split --secret --shares 5 --threshold 3 --recovery-codes
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto shamir combine "<encrypted 1>" "<encrypted 2>" "<encrypted 3>" --recovery-code "<code 1>" --recovery-code "<code 2>" --recovery-code "<code 3>"
```

Encrypt a file:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto aes-encrypt --in report.pdf --out report.pdf.enc --password
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto aes-decrypt --in report.pdf.enc --out report2.pdf --password
```

Encrypt with an AES key instead of a password. The text is also bound to a user id, so it cannot be used for another user:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto secret-keygen --out aes.key
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto aes-encrypt --text "A message" --key-file aes.key --associated-data "user:42"
```

Replace an AES key. The first `--key` encrypts, and the others are only used for what they have encrypted before:

```bash
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto secret-keygen --out 2026.key
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto aes-encrypt --text "A message" --key 2026=2026.key
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto secret-keygen --out 2027.key
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto aes-decrypt --cipher "<encrypted>" --key 2027=2027.key --key 2026=2026.key
java -jar commons-security-demo/target/commons-security-demo-0.13.0-SNAPSHOT.jar crypto aes-key-id --cipher "<encrypted>"
```

---

## Commands

| Command                   | Description                                                            |
|---------------------------|------------------------------------------------------------------------|
| `crypto aes-encrypt`      | Encrypts text or a file using AES-GCM and a password or AES keys.      |
| `crypto aes-decrypt`      | Decrypts text or a file using AES-GCM and a password or AES keys.      |
| `crypto aes-key-id`       | Prints which key of a key ring text is encrypted with.                 |
| `crypto keygen`           | Generates an RSA, EC, Ed25519 or post-quantum key pair, such as ML-DSA-87, as PEM files. |
| `crypto secret-keygen`    | Generates an AES or HMAC key and saves it to a file.                   |
| `crypto hybrid-encrypt`   | Encrypts text of any size with AES and an RSA public key. Prints JSON. |
| `crypto hybrid-decrypt`   | Decrypts the JSON from `hybrid-encrypt`.                               |
| `crypto sign`             | Signs text. The key decides the algorithm.                             |
| `crypto verify`           | Requires a valid signature. Otherwise fails with exit code 1.          |
| `crypto hmac`             | Creates an HMAC of text, for those who have the same key.              |
| `crypto hmac-verify`      | Requires a valid HMAC. Otherwise fails with exit code 1.               |
| `crypto password encode`  | Encodes a password for storage, with Argon2 by default.                |
| `crypto password matches` | Checks a password. The exit code is 1 if it does not match.            |
| `crypto password upgrade` | Encodes a password again with Argon2, if the current one is weaker.    |
| `crypto shamir split`     | Splits a secret or a file into shares, also with recovery codes.       |
| `crypto shamir combine`   | Recreates the secret. Fails with too few or wrong shares.              |
| `crypto shamir info`      | Prints the set and number of a share, and how many are needed.         |
| `crypto ecies-encrypt`    | Encrypts text with ECIES and an EC public key.                         |
| `crypto ecies-decrypt`    | Decrypts text from `ecies-encrypt`.                                    |
| `crypto pq-encrypt`       | Encrypts text with a post-quantum (X-Wing) public key.                 |
| `crypto pq-decrypt`       | Decrypts text from `pq-encrypt`.                                       |
| `crypto rsa-encrypt`      | Encrypts a short text with RSA-OAEP.                                   |
| `crypto rsa-decrypt`      | Decrypts text from `rsa-encrypt`.                                      |
| `crypto digest`           | Creates a digest of text or a file, with SHA-512/256 by default.       |

The commands that encrypt and decrypt with AES, hybrid encryption, ECIES and post-quantum encryption have the option `--associated-data`, which binds the data to a text, such as a user id.

`keygen` always gives the type of key that `--algorithm` names, also in later versions. The post-quantum ones are `x_wing` for encryption, and `ml_dsa_65_ed25519` for signatures. `ml_dsa_87` is also for signatures, for when others require ML-DSA-87.

The curve of an EC key is not covered by this. Without `--curve` it is secp384r1 (P-384), which can change in a later version. Use `--curve` to always get the same curve.

To view all commands:

```bash
java -jar commons-security-demo-0.13.0-SNAPSHOT.jar --help
```

Or help for a specific command:

```bash
java -jar commons-security-demo-0.13.0-SNAPSHOT.jar crypto aes-encrypt --help
```

---

## 🧰 Technology stack

- **Java 17+**
- **Maven 3.6.3+**
- **Picocli 4.7.x**
- **commons-security-core** (internal module)

---

## 🧾 Notes

- This demo JAR is **not published** to Maven Central — it is for local use only.
- It is shaded with all dependencies and can run **offline**.
- See commons-security documentation [here (github)](https://github.com/avec112/commons-security/) or [here (pdf)](https://avec112.github.io/commons-security/README.pdf)

---

## 📄 License

This project follows the same license as `commons-security-core`.

---

© 2025 Avec112
