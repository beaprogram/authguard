package dev.authguard.ledger.api;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** Error responses (CWE-209): correct status, problem+json body, no internals. */
class ErrorHandlingIT extends IntegrationTest {

    @Test
    void malformedJsonGivesBadRequestWithoutInternals() {
        MvcTestResult result = mvc.post().uri("/api/accounts")
                .header(HttpHeaders.AUTHORIZATION, bearer(tokens.validFor(fx.alice)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"name\": \"x\", \"currency\": ")
                .exchange();

        assertThat(result).hasStatus(HttpStatus.BAD_REQUEST);
        assertThat(result.getResponse().getContentType()).startsWith(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        assertNoInternalsLeaked(result);
    }

    @Test
    void typeMismatchGivesBadRequestWithoutInternals() {
        MvcTestResult result = getAs(fx.alice, "/api/accounts/not-a-number");

        assertThat(result).hasStatus(HttpStatus.BAD_REQUEST);
        assertNoInternalsLeaked(result);
    }

    @Test
    void validationFailureGivesBadRequestWithoutInternals() {
        MvcTestResult result = postAs(fx.alice, "/api/accounts", """
                {"name": "", "currency": "euro"}
                """);

        assertThat(result).hasStatus(HttpStatus.BAD_REQUEST);
        assertNoInternalsLeaked(result);
    }

    @Test
    void unknownEnumValueGivesBadRequestWithoutInternals() {
        MvcTestResult result = postAs(fx.alice, "/api/accounts/{id}/transactions", """
                {"type": "STEAL", "amount": 1.00}
                """, fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.BAD_REQUEST);
        assertNoInternalsLeaked(result);
    }

    @Test
    void unauthorizedResponseHasNoBodyInternals() {
        MvcTestResult result = getWithToken("eyJhbGciOiJSUzI1NiJ9.e30.AAAA", "/api/me");

        assertThat(result).hasStatus(HttpStatus.UNAUTHORIZED);
        assertNoInternalsLeaked(result);
        assertThat(result.getResponse().getHeader(HttpHeaders.WWW_AUTHENTICATE)).startsWith("Bearer");
    }

    @Test
    void unmappedPathIsDeniedByDefault() {
        assertThat(getAnonymous("/internal/debug")).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(getAs(fx.alice, "/internal/debug")).hasStatus(HttpStatus.FORBIDDEN);
    }
}
