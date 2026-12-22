package dev.authguard.ledger.api;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** Mass assignment (CWE-915): the profile endpoint accepts only displayName. */
class ProfileIT extends IntegrationTest {

    @Test
    void userCanReadOwnProfile() {
        MvcTestResult result = getAs(fx.alice, "/api/me");

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$.username").isEqualTo("alice");
        assertThat(result).bodyJson().extractingPath("$.email").isEqualTo("alice@ledger.test");
        assertThat(body(result)).doesNotContain("password").doesNotContain("bcrypt");
    }

    @Test
    void userCanChangeDisplayName() {
        MvcTestResult result = patchAs(fx.alice, "/api/me", """
                {"displayName": "Alice Renamed"}
                """);

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$.displayName").isEqualTo("Alice Renamed");
    }

    @Test
    void profileUpdateCannotEscalateRole() {
        MvcTestResult result = patchAs(fx.alice, "/api/me", """
                {"displayName": "Alice", "role": "ADMIN", "id": %d, "username": "admin"}
                """.formatted(fx.admin.getId()));

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$.role").isEqualTo("USER");
        assertThat(result).bodyJson().extractingPath("$.username").isEqualTo("alice");
        assertThat(fx.roleOf(fx.alice)).isEqualTo("USER");
        assertThat(fx.roleOf(fx.admin)).isEqualTo("ADMIN");
    }
}
