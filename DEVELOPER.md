# Development

## Code formatting

This project uses [Spotless](https://github.com/diffplug/spotless) to keep Java source formatting consistent across IDEs and build environments.

The Maven build is the source of truth for formatting. Do not rely on local IDE formatting settings as the final authority.

```bash
# Apply formatting locally
mvn spotless:apply

# Check formatting without changing files
mvn spotless:check
```

`mvn verify` also runs the Spotless check, so formatting issues should be fixed before opening a pull request.

The Java formatter is [Palantir Java Format](https://github.com/palantir/palantir-java-format), a deterministic formatter derived from Google Java Format.

For IntelliJ IDEA, the recommended setup is:

* Install the `Spotless Applier` plugin.
* Enable `Run spotless` under `Settings -> Tools -> Actions on Save`.
* Leave IntelliJ's own `Reformat code` and `Optimize imports` actions disabled on save.

This keeps the IDE aligned with the Maven configuration in `pom.xml`.

## Tests with BouncyCastle last and first

The library registers BouncyCastle as the last security provider, but an application can have registered it as the first. The order applies to the whole JVM, so Maven runs all the unit tests twice in each module, each time in a new JVM. The log says `Provider order: BouncyCastle is last` or `first`. The reports are in `target/surefire-reports` and `target/surefire-reports-bouncycastle-first`.

`mvn test -Dtest=...` runs the test in both orders. To run it in only one of them:

```bash
# BouncyCastle last
mvn -pl commons-security-core test-compile surefire:test@default-test -Dtest=RandomUtilTest

# BouncyCastle first
mvn -pl commons-security-core test-compile surefire:test@bouncycastle-first -Dtest=RandomUtilTest
```

In an IDE, BouncyCastle is last. Add `-Dtest.bouncyCastleFirst=true` to the VM options to have it first.

## JDKs in CI

CI runs the whole build with Temurin on these JDKs:

| JDK | System | Its own ML-DSA | Why |
|---|---|---|---|
| 17, the newest build | Linux, Windows and macOS | Yes | The lowest version the library supports |
| 17.0.13+11 | Linux | No | An older build of JDK 17, where BouncyCastle does ML-DSA |
| 25 | Linux | Yes | A newer LTS version |

The library often lets Java choose the provider, so that keys in hardware work. The JDK then decides whether an algorithm is done by the JDK or by BouncyCastle, and this differs between builds of JDK 17. ML-DSA is one example.

17.0.13+11 is pinned in `.github/workflows/maven.yml`. Do not upgrade it to a build with its own ML-DSA, since nothing would then test the JDKs without it. The step `Show the JDK` in the log says which build was used, and `Own ML-DSA: true` or `false`.

## Test key files with two users

Some of the protection of key files can only be tested with two users, which the JUnit tests cannot have. CI runs this after the build. To run it locally, you need Docker on Linux:

```bash
mvn verify
commons-security-demo/src/test/container/two-users.sh
```

## Test signatures with keys in an HSM

CI also signs with keys that cannot leave SoftHSM, an HSM in software, with the HSM provider and BouncyCastle each registered last and first. To run it locally, you need Docker on Linux, and network to install SoftHSM:

```bash
mvn verify
commons-security-demo/src/test/container/hsm.sh
```

`JDK_IMAGE=eclipse-temurin:25-jdk` before the command runs it with another JDK.

## Fuzz tests

`DamagedDataTest` makes random changes to valid cipher texts, shares, keys and JSON, and checks that they give the documented exceptions and never other data. Each build tests new changes. A failure says which seed to use to repeat it:

```bash
mvn -pl commons-security-core test -Dtest=DamagedDataTest -Dfuzz.seed=<seed>

# Search for longer, here with 20 times as many changes. Takes a few minutes
mvn -pl commons-security-core test -Dtest=DamagedDataTest -Dfuzz.factor=20
```

Use the same `fuzz.factor` as in the run that failed. When an error is fixed, also add a normal test with the data that caused it.

## Generate PDF locally

To generate a PDF version of the README locally, you can use your IDE's AsciiDoc plugin or install `asciidoctor-pdf`:

```bash
# Install asciidoctor-pdf, and rouge for colors in the code examples
gem install asciidoctor-pdf rouge

# Generate PDF
asciidoctor-pdf README.adoc -o README.pdf
```

## Version numbers

The README describes what `x.y.z` means for those who use the library. What decides the number is whether something can stop working, not how large the change is:

| Change | Before 1.0 | From 1.0 |
|---|---|---|
| Existing code or accepted input can stop working | `y` | `x` |
| New feature or method, or a method is deprecated | `y` | `y` |
| Fix without new API | `z` | `z` |

* After a release, `master` gets the next `z`, such as `0.11.1-SNAPSHOT`. Change it to the next `y` with the first commit that requires it.
* Changes are collected for a release. Only urgent fixes are released at once.
* If `master` already has changes for a new `y`, make an urgent fix on a branch from the tag of the latest release, and also add it to `master`.
* `@Deprecated(since = "<version>", forRemoval = false)` means that something is not recommended, but is not planned to be removed, such as making keys that NIST has deprecated. The Javadoc says why, and what to use instead. Only mark what makes new keys or data, not what reads or verifies existing ones.
* From 1.0, a method is deprecated with `forRemoval = true` in a `y` version before it is removed in the next `x`.
* Data formats from 0.10.0 or later can always be read, regardless of the version number.

## Format versions

The version of a format is not the version of the library. The rules:

* **A version never gets a new meaning.** The version alone decides which algorithms and parameters are used, or says exactly where in the header they are named. ECIES also depends on the curve of the key, and post-quantum encryption on the type of the key.
* **What a header names is authenticated**, and a name or value that is not supported is an error. There is no fallback to another algorithm.
* **Old uses are one way.** What is only kept for old data can be read or verified, never created.
* A new format gets the next free version, and the old ones can still be read. Encryption can start to write it in a new `y`, and the release notes must say so. Add samples to `CompatibilityTest` in a new file, add the version to the table, and change `FormatVersionTest` to the version after it.

What says which algorithm was used, and which versions are taken:

| Data | What says it | Taken | Next |
|---|---|---|---|
| AES text | `v1.<key size>.` with a password, `v1.key.` with a key, `v1.keyid.<id>.` with a key ring | 1 | 3 |
| AES bytes | `01 <key size>` with a password, `01 00` with a key, `01 01 <length> <id>` with a key ring | 1, and 2 for streams | 3 |
| AES streams and files | `02`, and then the same as for bytes | 2, and 1 for bytes | 3 |
| RSA | `v1.` | 1 | 2 |
| ECIES | `v1.` or the byte `01`, and the curve of the key | 1 | 2 |
| Post-quantum encryption | `v1.` or the byte `01`, and the type of the key | 1 | 2 |
| Hybrid encryption | `version` and `aesKeySize` in the JSON | 1.0 (from 0.9.0, cannot be read) and 2.0 | 3.0 |
| Shamir shares | `v1.` | 1 | 2 |
| Password hashes | The prefix, such as `{argon2}` | | |
| Files with private and public keys | The object identifier in PKCS#8 and X.509 | | |
| Files with AES and HMAC keys | Nothing. The method that loads the key decides. An encrypted file is AES text with a password | | |
| Signatures | Nothing. The key decides | | |
| HMAC and digest | Nothing. One fixed algorithm for each method | | |

AES bytes and streams share their numbers, so that one is never taken for the other. AES text skips 2, so that `v3` and `03` will mean the same.

## API compatibility

`mvn verify` compares the public API of `commons-security-core` with the release in `api.baseline.version` in `commons-security-core/pom.xml`, using [japicmp](https://siom79.github.io/japicmp/). The build fails if a change can break code that uses the library, at compile time or at run time. The package `io.github.avec112.security.internal` is not part of the API and is not checked. The report is in `commons-security-core/target/japicmp/`.

A change that breaks code needs a new `y` before 1.0, and a new `x` from 1.0 (see above). When the break is intended, accept it with an `<exclude>` in the japicmp configuration, such as `<exclude>io.github.avec112.security.crypto.random.RandomUtil#randomHex(int)</exclude>`, and add it to the release notes.

After a release, set `api.baseline.version` to the released version, and remove the excludes for accepted breaks.

## Local Maven repository

Maven 3.10.3, which uses Maven Resolver 2, makes `mvn install` put each `pom.xml` in `~/.m2` as a hard link, not a copy. `deploy` installs too. A later change to `pom.xml`, such as `versions:set` after a release, then also changes the installed POM of the release. `.mvn/maven.config` turns this off with `-Daether.installer.hardLink=false`. Keep it there.

A local repository that was installed into before the setting can still have such POMs. A project on the same machine that uses a release then fails with `Could not find artifact io.github.avec112:commons-security:pom:<x.y.z-SNAPSHOT>`, and japicmp compares with the wrong POM. Delete the versions that are hard links. The releases are downloaded from Maven Central again, and the next `mvn install` installs the snapshot:

```bash
find ~/.m2/repository/io/github/avec112 -name '*.pom' -links +1 -exec dirname {} \; | sort -u | xargs rm -r
```

## Release how to!

### Files needed
See `jreleaser.yml`

Create `~/.jreleaser/config.properties`

```properties
# --- GitHub access ---
JRELEASER_GITHUB_TOKEN=<github-token>

# --- GPG ---
JRELEASER_GPG_PASSPHRASE=<passphrase>

# --- Maven Central ---
JRELEASER_MAVENCENTRAL_USERNAME=<username>
JRELEASER_MAVENCENTRAL_PASSWORD=<>

# Optional defaults (handy if you have multiple projects)
JRELEASER_DEFAULT_REPO_OWNER=Avec112
JRELEASER_DEFAULT_REPO_NAME=commons-security
```

### Before the release

The dry run does not check that the credentials are valid. Maven Central comes before GitHub, so an expired GitHub token is not discovered until the version is published. Check it first. The answer should be `200`:

```bash
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: Bearer $(grep '^JRELEASER_GITHUB_TOKEN=' ~/.jreleaser/config.properties | cut -d= -f2-)" \
  https://api.github.com/user
```

Write the release notes in `.scratch/releases/<version>.md`. The directory is in `.gitignore`, and the text is published on the GitHub release. JReleaser only lists the commits. Start with what those who upgrade must know, such as data or methods that no longer work.

### Release steps

The example releases `0.10.1`. Nothing is pushed or published before the dry run has succeeded.

```bash
mvn versions:set -DnewVersion=0.10.1 -DgenerateBackupPoms=false
# Update the version in README.adoc (project-version, badge, Installation) and commons-security-demo/README.md
# Replace the chapter "What's New" in README.adoc, right after Overview, with one for this version: four to six short points
# from the release notes, with what those who upgrade must do first. It only covers the latest version, and links to the
# release notes for older ones

# Build, test and put the files in a local directory
mvn clean deploy -DaltDeploymentRepository=local::default::file://$(pwd)/target/staging-deploy

git add -u
git commit -m "Release 0.10.1"

# Signs the files, but does not upload them
mvn -N jreleaser:full-release -Djreleaser.dry.run=true

# Wait until the build is green on GitHub
git push

# Publishes to Maven Central, and creates the tag and the release on GitHub. A version on Maven Central can never be
# changed or deleted. The validation can take several minutes. Do not press Publish or Drop on central.sonatype.com
mvn -N jreleaser:full-release

# Replace the list of commits with the release notes. The build of the tag adds README.pdf to the release
gh release edit v0.10.1 --notes-file .scratch/releases/0.10.1.md

# Verify publishing https://central.sonatype.com/artifact/io.github.avec112/commons-security-core

# Update version after successful release
mvn versions:set -DnewVersion=0.10.2-SNAPSHOT -DgenerateBackupPoms=false
# Update project-version and badge in README.adoc, and commons-security-demo/README.md. Installation keeps the released version
# Set api.baseline.version in commons-security-core/pom.xml to 0.10.1, and remove the excludes for accepted breaks
git add -u
git commit -m "Next development iteration 0.10.2-SNAPSHOT"
git push
```

### If it fails after Maven Central

Do not run `full-release` again if the version is on Maven Central, since the same version cannot be published twice. Create the tag and the release with `gh` instead, from the release commit:

```bash
gh release create v0.10.1 --target $(git rev-parse HEAD) --title "commons-security 0.10.1" --notes-file .scratch/releases/0.10.1.md
```
