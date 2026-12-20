package io.github.avec112.security.crypto.domain;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.shamir.Secret;
import io.github.avec112.security.crypto.shamir.Shamir;
import io.github.avec112.security.crypto.shamir.Share;
import io.github.avec112.security.crypto.shamir.Shares;
import org.junit.jupiter.api.Test;

/** Secret values must not end up in logs through string concatenation or logging of objects. */
class SecretValuesToStringTest {

    private static final String VALUE = "TopSecret";

    @Test
    void passwordIsMasked() {
        assertThat(new Password(VALUE)).hasToString("Password(value=***)");
    }

    @Test
    void plainTextIsMasked() {
        assertThat(new PlainText(VALUE)).hasToString("PlainText(value=***)");
    }

    @Test
    void secretIsMasked() {
        assertThat(new Secret(VALUE)).hasToString("Secret(value=***)");
    }

    @Test
    void shareIsMasked() {
        assertThat(new Share(VALUE)).hasToString("Share(value=***)");
    }

    @Test
    void sharesDoNotRevealTheShares() {
        Shares shares = Shamir.splitSecret(new Secret(VALUE), 3, 2);

        assertThat(shares.toString()).doesNotContain(shares.get(0).getValue());
    }
}
