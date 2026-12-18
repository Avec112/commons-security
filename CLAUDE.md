# commons-security

Kryptobibliotek for Java, publisert på Maven Central (`io.github.avec112`).

- `commons-security-core`: selve biblioteket
- `commons-security-demo`: Picocli-CLI som bruker core

## Kommandoer (kjør fra rotmappen)

- Full sjekk, samme faser som CI: `mvn -B verify`
- Én testklasse: `mvn -B -pl commons-security-core test -Dtest=AesUtilTest`
- Én testmetode: `-Dtest=AesUtilTest#metodenavn`
- Formatering: `mvn spotless:apply` (`verify` feiler ved formatavvik)
- Dekningsrapport etter `verify`: `commons-security-core/target/site/jacoco/index.html`

## Regler

- Koden må kompilere med `release=11`, selv om CI kjører JDK 21.
- `CryptoUtil` er fasaden. Logikken ligger i underpakkene (`aes`, `rsa`, `ecc`, `hybrid`, `sign` osv.).
- Klasser som trenger BouncyCastle, arver `BouncyCastleProviderInitializer`, som registrerer BC som provider nr. 1. Tester som ikke bruker en slik klasse, må selv arve den.
- Ikke endre algoritmer, standardverdier eller format på kryptert data uten å avklare det først. Det kan gjøre eksisterende data uleselige.
- `Password` og `PlainText` må aldri logges. Lombok `@Value` tar med verdien i `toString()`.
- Foretrekk uforanderlige datatyper (`final`, `@Value`).
- Oppdater `README.adoc` når det offentlige API-et endres.

## Tester

- JUnit Jupiter og AssertJ. Testene kjører parallelt, så unngå delt, muterbar tilstand.
- Kryptering bruker tilfeldig IV/salt. Test at kryptering og dekryptering gir originalen, ikke mot fast chiffertekst.

## Release

Se `DEVELOPER.md`. Ikke kjør `deploy`, `jreleaser` eller `versions:set` uten at brukeren ber om det.
