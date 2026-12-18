package io.github.avec112.security.crypto.aes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.when;

import io.github.avec112.security.crypto.domain.Password;
import io.github.avec112.security.crypto.domain.PlainText;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;

@SuppressWarnings("deprecation")
class AesEncryptorTest {

    public static final String PASSWORD = "password";
    public static final String PLAIN_TEXT = "plaintext";

    @Mock
    private Password password;

    @Mock
    private PlainText plainText;

    private AesEncryptor encryptor;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
        when(password.getValue()).thenReturn(PASSWORD);
        when(plainText.getValue()).thenReturn(PLAIN_TEXT);
        encryptor = AesEncryptor.withPasswordAndText(password, plainText);
    }

    @Test
    void withModeDefault() {
        assertThat(encryptor.getMode()).isEqualTo(EncryptionMode.GCM);
    }

    @Test
    void ctrIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> encryptor.withMode(EncryptionMode.CTR));
    }

    @Test
    void encryptCreatesTheCurrentFormat() throws Exception {
        assertThat(encryptor.withKeySize(AesKeySize.BIT_192).encrypt().getValue())
                .startsWith("v1.192.");
    }

    @Test
    void withKeySizeDefault() {
        assertThat(encryptor.getAesKeySize()).isEqualTo(AesKeySize.BIT_256);
    }

    @Test
    void withKeySize128() {
        // Arrange
        AesKeySize aesKeySize = AesKeySize.BIT_128;

        // Act
        encryptor.withKeySize(aesKeySize);

        // Assert
        assertThat(encryptor.getAesKeySize()).isEqualTo(aesKeySize);
    }

    @Test
    void getPassword() {
        assertThat(encryptor.getPassword().getValue()).isEqualTo(PASSWORD);
    }

    @Test
    void getPlainText() {
        assertThat(encryptor.getPlainText().getValue()).isEqualTo(PLAIN_TEXT);
    }
}
