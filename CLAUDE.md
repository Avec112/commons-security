# commons-security

Cryptography library for Java, published on Maven Central (`io.github.avec112`).

- `commons-security-core`: the library itself
- `commons-security-demo`: Picocli CLI that uses core

## Commands (run from the root directory)

- Full check, same phases as CI: `mvn -B verify`
- Key files with two users, after `verify`: `commons-security-demo/src/test/container/two-users.sh` (needs Docker on Linux, also run in CI). Run it when the writing of files in `KeyStorageUtil` or `TemporaryFile` changes.
- Signatures with keys in an HSM, after `verify`: `commons-security-demo/src/test/container/hsm.sh` (needs Docker on Linux and network, also run in CI). Run it when `SignatureUtil` changes.
- One test class: `mvn -B -pl commons-security-core test -Dtest=AesUtilTest`
- One test method: `-Dtest=AesUtilTest#methodName`
- The unit tests run twice, in separate JVMs: with BouncyCastle as the last provider (`default-test`) and as the first (`bouncycastle-first`). To run a test in only one of them: `mvn -B -pl commons-security-core test-compile surefire:test@bouncycastle-first -Dtest=AesUtilTest`
- Formatting: `mvn spotless:apply` (`verify` fails if the formatting is wrong)
- API compatibility: `verify` fails if the public API of core breaks code that uses the previous release (japicmp, see `DEVELOPER.md`). Do not accept a break with an `<exclude>` without clarifying it first.
- Coverage report after `verify`: `commons-security-core/target/site/jacoco/index.html`

## Rules

- All code and documentation must be in English. This includes comments, Javadoc, test names, error messages, commit messages, issues and pull requests.
- The code must compile with `release=17`. CI runs JDK 17, which is the lowest version the library supports, on Linux, Windows and macOS. On Linux it also runs an older, pinned build of JDK 17 and JDK 25 (see `DEVELOPER.md`).
- `CryptoUtil` is the facade. The logic is in the subpackages (`aes`, `rsa`, `ecc`, `hybrid`, `sign` etc.).
- Classes that are only public because several packages use them belong in `io.github.avec112.security.internal`. It is not part of the API.
- Classes that need BouncyCastle extend `BouncyCastleProviderInitializer` and pass `PROVIDER` to `getInstance`. BC is registered last, so that the default providers of the host application are not changed. The exception is `Cipher`, `Signature` and `Mac` with keys from the user: there the provider is omitted, so that Java can choose one that supports the key (e.g. HSM), and all parameters must be set explicitly.
- Do not change algorithms, default values or the format of encrypted data without clarifying it first. It can make existing data unreadable.
- 0.10.0 is the starting point for compatibility: everything created by 0.10.0 or later must remain readable and verifiable. If a format changes, it gets a new version, and the old one can still be read. `CompatibilityTest` checks this against fixed samples in `src/test/resources/compatibility/`. They must not be regenerated after 0.10.0 has been released. Add a new file for new formats instead.
- The value in `Password`, `PlainText`, `Secret` and `Share` must never be logged. `toString()` masks it. New types with secrets must do the same, since Lombok `@Value` otherwise includes the value.
- Prefer immutable data types (`final`, `@Value`).
- Update `README.adoc` when the public API changes.
- New features in the API must also get a command in `commons-security-demo`, with a test and a row in the command table in the `README.md` of the demo.
- Version numbers: before 1.0, changes that can break existing code and new features give a new `y` in `x.y.z`, and only fixes give a new `z`. See `DEVELOPER.md`.

## Tests

- JUnit Jupiter and AssertJ. The tests run in parallel, so avoid shared, mutable state.
- Encryption uses a random IV/salt. Test that encryption followed by decryption gives the original, not against a fixed cipher text.

## Release

See `DEVELOPER.md`. Do not run `deploy`, `jreleaser` or `versions:set` unless the user asks for it.

## Working files

- Specs, plans, reviews and session notes go in `.scratch/` (for example `.scratch/superpowers/specs/`), not in `docs/`. `.scratch/` is in `.gitignore`.
- `docs/` is only for documentation that is committed, such as the PDF theme in `docs/pdf-theme/`.
