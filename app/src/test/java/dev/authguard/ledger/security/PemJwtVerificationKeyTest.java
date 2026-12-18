package dev.authguard.ledger.security;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.FileSystemResource;

/** Outside dev/test, startup must fail without a valid verification key: fail closed. */
class PemJwtVerificationKeyTest {

    private static JwtProperties withKey(org.springframework.core.io.Resource resource) {
        return new JwtProperties("ledger-api", "ledger-api", Duration.ofMinutes(15), Duration.ofSeconds(30), resource);
    }

    @Test
    void missingKeyLocationFailsStartup() {
        assertThatThrownBy(() -> new PemJwtVerificationKey(withKey(null)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("public-key-location");
    }

    @Test
    void nonexistentKeyFileFailsStartup() {
        assertThatThrownBy(() -> new PemJwtVerificationKey(withKey(new FileSystemResource("/nonexistent/key.pem"))))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void garbageKeyFailsStartup() {
        ByteArrayResource garbage = new ByteArrayResource(
                "-----BEGIN PUBLIC KEY-----\nbm90IGEga2V5\n-----END PUBLIC KEY-----\n".getBytes()) {
            @Override
            public boolean exists() {
                return true;
            }
        };

        assertThatThrownBy(() -> new PemJwtVerificationKey(withKey(garbage)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Could not read RSA public key");
    }
}
