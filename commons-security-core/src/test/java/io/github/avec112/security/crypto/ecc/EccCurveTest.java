package io.github.avec112.security.crypto.ecc;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.avec112.security.crypto.KeyGeneratorUtil;
import java.security.interfaces.ECPublicKey;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class EccCurveTest {

    @ParameterizedTest
    @EnumSource(EccCurve.class)
    void keySizeIsTheSizeOfTheCurve(EccCurve curve) {
        ECPublicKey key =
                (ECPublicKey) KeyGeneratorUtil.generateEcKeyPair(curve).getPublic();

        assertThat(curve.getKeySize())
                .isEqualTo(key.getParams().getCurve().getField().getFieldSize());
    }
}
