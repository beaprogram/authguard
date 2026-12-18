package dev.authguard.ledger.api;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** Function-level authorization (CWE-862, CWE-807): admin routes require the ADMIN role from the token. */
class AdminAuthorizationIT extends IntegrationTest {

    @ParameterizedTest
    @ValueSource(strings = {"/api/admin/users", "/api/admin/accounts"})
    void userIsForbiddenFromAdminReads(String path) {
        assertThat(getAs(fx.alice, path)).hasStatus(HttpStatus.FORBIDDEN);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/admin/users", "/api/admin/accounts"})
    void anonymousIsUnauthorizedOnAdminReads(String path) {
        assertThat(getAnonymous(path)).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void userCannotChangeRoles() {
        MvcTestResult result = patchAs(fx.alice, "/api/admin/users/{id}/role", """
                {"role": "ADMIN"}
                """, fx.alice.getId());

        assertThat(result).hasStatus(HttpStatus.FORBIDDEN);
        assertThat(fx.roleOf(fx.alice)).isEqualTo("USER");
    }

    @Test
    void adminCanListUsersAndAccounts() {
        assertThat(getAs(fx.admin, "/api/admin/users")).hasStatus(HttpStatus.OK)
                .bodyJson().extractingPath("$[*].username").asArray().contains("alice", "bob", "admin");
        assertThat(getAs(fx.admin, "/api/admin/accounts")).hasStatus(HttpStatus.OK)
                .bodyJson().extractingPath("$.length()").isEqualTo(3);
    }

    @Test
    void adminCanChangeAnotherUsersRole() {
        MvcTestResult result = patchAs(fx.admin, "/api/admin/users/{id}/role", """
                {"role": "ADMIN"}
                """, fx.bob.getId());

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(fx.roleOf(fx.bob)).isEqualTo("ADMIN");
    }

    @Test
    void adminCannotChangeOwnRole() {
        MvcTestResult result = patchAs(fx.admin, "/api/admin/users/{id}/role", """
                {"role": "USER"}
                """, fx.admin.getId());

        assertThat(result).hasStatus(HttpStatus.UNPROCESSABLE_CONTENT);
        assertThat(fx.roleOf(fx.admin)).isEqualTo("ADMIN");
    }

    @ParameterizedTest
    @ValueSource(strings = {"X-User-Role", "X-Role", "X-Roles", "X-Authorities", "Role"})
    void roleHeadersFromClientAreIgnored(String header) {
        MvcTestResult result = mvc.get().uri("/api/admin/users")
                .header(HttpHeaders.AUTHORIZATION, bearer(tokens.validFor(fx.alice)))
                .header(header, "ADMIN")
                .header(header, "ROLE_ADMIN")
                .exchange();

        assertThat(result).hasStatus(HttpStatus.FORBIDDEN);
    }

    @Test
    void roleHeaderDoesNotHelpOnRoleChangeEither() {
        MvcTestResult result = mvc.patch().uri("/api/admin/users/{id}/role", fx.alice.getId())
                .header(HttpHeaders.AUTHORIZATION, bearer(tokens.validFor(fx.alice)))
                .header("X-User-Role", "ADMIN")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"role": "ADMIN"}
                        """)
                .exchange();

        assertThat(result).hasStatus(HttpStatus.FORBIDDEN);
        assertThat(fx.roleOf(fx.alice)).isEqualTo("USER");
    }
}
