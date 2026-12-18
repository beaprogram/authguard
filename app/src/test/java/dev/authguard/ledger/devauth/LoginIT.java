package dev.authguard.ledger.devauth;

import static org.assertj.core.api.Assertions.assertThat;

import com.jayway.jsonpath.JsonPath;
import dev.authguard.ledger.support.Fixtures;
import dev.authguard.ledger.support.IntegrationTest;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** Dev login (CWE-307 brute force, CWE-204 user enumeration). */
class LoginIT extends IntegrationTest {

    /** Each test gets its own client address so per-client rate-limit buckets do not leak between tests. */
    private static final AtomicInteger CLIENT = new AtomicInteger(1);

    private final String clientAddress = "10.0.0." + CLIENT.getAndIncrement();

    private MvcTestResult login(String username, String password) {
        return mvc.post().uri("/auth/login")
                .with(request -> {
                    request.setRemoteAddr(clientAddress);
                    return request;
                })
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"username": "%s", "password": "%s"}
                        """.formatted(username, password))
                .exchange();
    }

    @Test
    void validCredentialsReturnAWorkingToken() {
        MvcTestResult result = login("alice", Fixtures.ALICE_PASSWORD);

        assertThat(result).hasStatus(HttpStatus.OK);
        String token = JsonPath.read(body(result), "$.access_token");
        assertThat(mvc.get().uri("/api/me").header(HttpHeaders.AUTHORIZATION, bearer(token)).exchange())
                .hasStatus(HttpStatus.OK)
                .bodyJson().extractingPath("$.username").isEqualTo("alice");
    }

    @Test
    void wrongPasswordAndUnknownUserLookTheSame() {
        MvcTestResult wrongPassword = login("alice", "not-the-password");
        MvcTestResult unknownUser = login("nobody-" + UUID.randomUUID(), "whatever");

        assertThat(wrongPassword).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(unknownUser).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(body(wrongPassword)).isEqualTo(body(unknownUser));
        assertNoInternalsLeaked(wrongPassword);
    }

    @Test
    void repeatedFailuresAreRateLimited() {
        for (int i = 0; i < 5; i++) {
            assertThat(login("bob", "guess-" + i)).hasStatus(HttpStatus.UNAUTHORIZED);
        }

        MvcTestResult sixth = login("bob", "guess-5");

        assertThat(sixth).hasStatus(HttpStatus.TOO_MANY_REQUESTS);
        assertThat(sixth.getResponse().getHeader(HttpHeaders.RETRY_AFTER)).isNotBlank();
    }

    @Test
    void correctPasswordIsAlsoBlockedDuringLockout() {
        for (int i = 0; i < 5; i++) {
            login("admin", "guess-" + i);
        }

        assertThat(login("admin", Fixtures.ADMIN_PASSWORD)).hasStatus(HttpStatus.TOO_MANY_REQUESTS);
    }

    @Test
    void malformedLoginRequestIsRejectedWithoutDetails() {
        MvcTestResult result = mvc.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"username\": ")
                .exchange();

        assertThat(result).hasStatus(HttpStatus.BAD_REQUEST);
        assertNoInternalsLeaked(result);
    }
}
