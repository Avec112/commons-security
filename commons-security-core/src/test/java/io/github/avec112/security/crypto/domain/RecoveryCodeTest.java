package io.github.avec112.security.crypto.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.avec112.security.crypto.CryptoUtil;
import io.github.avec112.security.crypto.KeyGeneratorUtil;
import io.github.avec112.security.crypto.error.BadCipherTextException;
import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Share;
import io.github.avec112.security.crypto.shamir.Shares;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class RecoveryCodeTest {

    private static final String CODE = "7KQM-X4RT-9HWB-C2PN-V6DJ";
    private static final String USED = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

    @Test
    void hasFiveGroupsWithoutCharactersThatAreEasyToMixUp() {
        for (int i = 0; i < 1000; i++) {
            assertThat(RecoveryCode.generate().getValue()).matches("[2-9A-HJ-NP-Z]{4}(-[2-9A-HJ-NP-Z]{4}){4}");
        }
    }

    @Test
    void usesAllTheCharactersInEveryPosition() {
        Set<String> found = new HashSet<>();
        for (int i = 0; i < 2000; i++) {
            String characters = RecoveryCode.generate().getValue().replace("-", "");
            for (int position = 0; position < characters.length(); position++) {
                found.add(position + ":" + characters.charAt(position));
            }
        }

        assertThat(found).hasSize(20 * 32);
        assertThat(found.stream()
                        .map(value -> value.substring(value.indexOf(':') + 1))
                        .collect(Collectors.toSet()))
                .containsExactlyInAnyOrder(USED.split(""));
    }

    @Test
    void isNeverTheSame() {
        Set<RecoveryCode> codes = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            codes.add(RecoveryCode.generate());
        }

        assertThat(codes).hasSize(1000);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                CODE,
                "7kqm-x4rt-9hwb-c2pn-v6dj",
                "7KQMX4RT9HWBC2PNV6DJ",
                "7KQM X4RT 9HWB C2PN V6DJ",
                "  7KQM - X4RT\t9HWB\nC2PN--V6DJ ",
                "7KQM\u2013X4RT\u20149HWB\u2212C2PN\u00ADV6DJ",
                "\uFEFF7KQM\u00A0X4RT\u200B9HWB-C2PN-V6DJ",
            })
    void readsTheWaysPeopleTypeIt(String typed) {
        RecoveryCode code = RecoveryCode.parse(typed);

        assertThat(code.getValue()).isEqualTo(CODE);
        assertThat(code).isEqualTo(RecoveryCode.parse(CODE));
    }

    @Test
    void readsWhatItMakes() {
        RecoveryCode code = RecoveryCode.generate();

        assertThat(RecoveryCode.parse(code.getValue())).isEqualTo(code);
        assertThat(RecoveryCode.parse(code.getValue().toLowerCase(Locale.ROOT))).isEqualTo(code);
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "O", "o", "1", "I", "i"})
    void saysThatACharacterIsNeverUsed(String character) {
        assertThatThrownBy(() -> RecoveryCode.parse(CODE.replace("Q", character)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("The letters I and O and the digits 0 and 1 are never used in a recovery code");
    }

    @ParameterizedTest
    @ValueSource(strings = {"Ø", "ß", "_", "=", "\u0663", "\uFF17"})
    void rejectsOtherCharacters(String character) {
        assertThatThrownBy(() -> RecoveryCode.parse(CODE.replace("Q", character)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("A recovery code only has the letters A to Z and digits");
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "7KQM-X4RT-9HWB-C2PN", "7KQM-X4RT-9HWB-C2PN-V6D", CODE + "2"})
    void rejectsTheWrongLength(String typed) {
        assertThatThrownBy(() -> RecoveryCode.parse(typed))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("A recovery code has 20 characters, but this has "
                        + typed.replace("-", "").strip().length());
    }

    @Test
    void rejectsNull() {
        assertThatThrownBy(() -> RecoveryCode.parse(null)).isInstanceOf(NullPointerException.class);
    }

    @Test
    void isMaskedInLogs() {
        assertThat(RecoveryCode.parse(CODE)).hasToString("RecoveryCode(value=***)");
    }

    /** The text on the paper must work as the password in other tools as well. */
    @Test
    void thePasswordIsWhatIsWrittenOnPaper() {
        assertThat(RecoveryCode.parse("7kqmx4rt9hwbc2pnv6dj").toPassword()).isEqualTo(new Password(CODE));
    }

    @Test
    void threePeopleRecreateAKeyWithTheirCodes() throws Exception {
        byte[] key = KeyGeneratorUtil.generateAesKey().getEncoded();
        Shares shares = Shamir.splitSecret(key, 8, 3);
        Share[] opened = new Share[3];
        for (int i = 0; i < opened.length; i++) {
            RecoveryCode code = RecoveryCode.generate();
            CipherText stored =
                    CryptoUtil.aesEncrypt(new PlainText(shares.get(i).getValue()), code.toPassword());
            RecoveryCode typed = RecoveryCode.parse(code.getValue().toLowerCase(Locale.ROOT));

            opened[i] =
                    new Share(CryptoUtil.aesDecrypt(stored, typed.toPassword()).getValue());

            assertThatThrownBy(() -> CryptoUtil.aesDecrypt(
                            stored, RecoveryCode.generate().toPassword()))
                    .isInstanceOf(BadCipherTextException.class);
        }

        assertThat(Shamir.combineSharesToBytes(opened)).isEqualTo(key);
    }
}
