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

- Koden må kompilere med `release=17`. CI kjører JDK 17, som er den laveste versjonen biblioteket støtter.
- `CryptoUtil` er fasaden. Logikken ligger i underpakkene (`aes`, `rsa`, `ecc`, `hybrid`, `sign` osv.).
- Klasser som trenger BouncyCastle, arver `BouncyCastleProviderInitializer` og sender `PROVIDER` til `getInstance`. BC registreres sist, så vertsapplikasjonens standardprovidere ikke endres. Unntaket er `Cipher`, `Signature` og `Mac` med nøkler fra brukeren: der utelates provideren, så Java kan velge en som støtter nøkkelen (f.eks. HSM), og alle parametere må angis eksplisitt.
- Ikke endre algoritmer, standardverdier eller format på kryptert data uten å avklare det først. Det kan gjøre eksisterende data uleselige.
- 0.10.0 er startpunktet for kompatibilitet: alt som er laget av 0.10.0 eller nyere, skal kunne leses og verifiseres. Endres et format, får det ny versjon, og den gamle kan fortsatt leses. `CompatibilityTest` sjekker dette mot faste eksempler i `src/test/resources/compatibility/`. De skal ikke genereres på nytt etter at 0.10.0 er utgitt. Legg i stedet til en ny fil for nye formater.
- Verdien i `Password`, `PlainText`, `Secret` og `Share` må aldri logges. `toString()` maskerer den. Nye typer med hemmeligheter må gjøre det samme, siden Lombok `@Value` ellers tar med verdien.
- Foretrekk uforanderlige datatyper (`final`, `@Value`).
- Oppdater `README.adoc` når det offentlige API-et endres.
- Nye funksjoner i API-et skal også få en kommando i `commons-security-demo`, med test og en rad i kommandotabellen i demoens `README.md`.

## Tester

- JUnit Jupiter og AssertJ. Testene kjører parallelt, så unngå delt, muterbar tilstand.
- Kryptering bruker tilfeldig IV/salt. Test at kryptering og dekryptering gir originalen, ikke mot fast chiffertekst.

## Release

Se `DEVELOPER.md`. Ikke kjør `deploy`, `jreleaser` eller `versions:set` uten at brukeren ber om det.
