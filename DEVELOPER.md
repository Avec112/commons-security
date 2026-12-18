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

## Generate PDF locally

To generate a PDF version of the README locally, you can use your IDE's AsciiDoc plugin or install `asciidoctor-pdf`:

```bash
# Install asciidoctor-pdf
gem install asciidoctor-pdf

# Generate PDF
asciidoctor-pdf README.adoc -o README.pdf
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




### Release steps
```bash
mvn clean verify

mvn versions:set -DnewVersion=0.10.0
# Update the version in README.adoc (project-version, badge, Installation) and commons-security-demo/README.md

git add .
git commit -m "Release 0.10.0"
git push

mvn clean deploy -DaltDeploymentRepository=local::default::file://$(pwd)/target/staging-deploy
mvn -N jreleaser:full-release -Djreleaser.dry.run=true
mvn -N jreleaser:full-release

# Verify publishing https://central.sonatype.com/ 

# Update version after successful release
mvn versions:set -DnewVersion=0.10.1-SNAPSHOT
# Update project-version and badge in README.adoc, and commons-security-demo/README.md
git add .
git commit -m "Next development iteration 0.10.1-SNAPSHOT"
git push
```