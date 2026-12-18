package dev.authguard.ledger.security;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.support.IntegrationTest;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

/**
 * Token validation (CWE-287, CWE-347, CWE-321). Every forged or out-of-policy token must get 401.
 * Tokens are real JWTs sent through the real filter chain, not mocked authentications.
 */
class JwtValidationIT extends IntegrationTest {

    private static final String PROTECTED = "/api/me";

    @Test
    void validTokenIsAccepted() {
        assertThat(getWithToken(tokens.validFor(fx.alice), PROTECTED)).hasStatus(HttpStatus.OK);
    }

    @Test
    void missingTokenIsRejected() {
        assertThat(getAnonymous(PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void garbageTokenIsRejected() {
        assertThat(getWithToken("not-a-jwt", PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void expiredTokenIsRejected() {
        String token = tokens.signedWithRealKey(fx.alice, c -> c
                .issueTime(Date.from(Instant.now().minusSeconds(3600)))
                .notBeforeTime(Date.from(Instant.now().minusSeconds(3600)))
                .expirationTime(Date.from(Instant.now().minusSeconds(120))));

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenWithoutExpiryIsRejected() {
        String token = tokens.signedWithRealKey(fx.alice, c -> c.expirationTime(null));

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenForAnotherAudienceIsRejected() {
        String token = tokens.signedWithRealKey(fx.alice, c -> c.audience(List.of("some-other-api")));

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenWithoutAudienceIsRejected() {
        String token = tokens.signedWithRealKey(fx.alice, c -> c.audience((String) null));

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenFromAnotherIssuerIsRejected() {
        String token = tokens.signedWithRealKey(fx.alice, c -> c.issuer("https://evil.example"));

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenSignedWithAttackerKeyIsRejected() {
        String token = tokens.signedWithAttackerKey(fx.alice, c -> c);

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void hs256TokenWithGuessableSecretIsRejected() {
        byte[] weakSecret = "secretsecretsecretsecretsecret12".getBytes(StandardCharsets.UTF_8);
        String token = tokens.hs256(fx.alice, weakSecret, c -> c);

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void algorithmConfusionWithPublicKeyAsHmacSecretIsRejected() {
        String token = tokens.hs256(fx.alice, tokens.publicKeyBytes(), c -> c);

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void unsignedAlgNoneTokenIsRejected() {
        String token = tokens.unsigned(fx.alice, c -> c);

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tamperedPayloadIsRejected() {
        String[] parts = tokens.validFor(fx.alice).split("\\.");
        String payload = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8)
                .replace("\"USER\"", "\"ADMIN\"");
        String forged = parts[0] + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.getBytes(StandardCharsets.UTF_8)) + "." + parts[2];

        assertThat(getWithToken(forged, "/api/admin/users")).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenWithoutUserIdClaimIsRejected() {
        String token = tokens.signedWithRealKey(fx.alice, c -> c.claim(JwtConfig.USER_ID_CLAIM, null));

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void tokenWithoutRolesClaimIsRejected() {
        String token = tokens.signedWithRealKey(fx.alice, c -> c.claim(JwtConfig.ROLES_CLAIM, null));

        assertThat(getWithToken(token, PROTECTED)).hasStatus(HttpStatus.UNAUTHORIZED);
    }
}
