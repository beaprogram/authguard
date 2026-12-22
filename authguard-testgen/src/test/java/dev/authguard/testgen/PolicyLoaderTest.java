package dev.authguard.testgen;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class PolicyLoaderTest {

    static final String HEADER = """
            version: 1
            application: toy
            personas:
              owner: {username: alice, password: pw-a}
              other: {username: bob, password: pw-b}
              anonymous: {}
            login: {method: POST, path: /login, body: '{"u": "${username}", "p": "${password}"}', token: access_token}
            """;

    static Policy parse(String endpoints) {
        return PolicyLoader.parse(HEADER + endpoints);
    }

    @Test
    void parsesSingleCaseAndMultiCaseEndpoints() {
        Policy policy = parse("""
                endpoints:
                  - endpoint: GET /items
                    expect: {owner: allow, other: allow, anonymous: unauthenticated}
                  - endpoint: GET /items/{id}
                    cases:
                      - name: owner's item
                        path: {id: "1"}
                        expect: {owner: allow, other: deny, anonymous: unauthenticated}
                """);

        assertThat(policy.endpoints()).hasSize(2);
        assertThat(policy.endpoints().get(0).cases().get(0).name()).isEqualTo("default");
        assertThat(policy.endpoints().get(1).cases().get(0).expect()).containsEntry("other", Outcome.DENY);
        assertThat(policy.personas().get("anonymous").anonymous()).isTrue();
    }

    @Test
    void everyCaseMustNameEveryPersona() {
        assertThatThrownBy(() -> parse("""
                endpoints:
                  - endpoint: GET /items
                    expect: {owner: allow, other: allow}
                """)).isInstanceOf(PolicyException.class).hasMessageContaining("[anonymous]");
    }

    @Test
    void typosAreErrorsNotSilentSkips() {
        assertThatThrownBy(() -> parse("""
                endpoints:
                  - endpoint: GET /items
                    expect: {owner: allow, othr: deny, other: deny, anonymous: unauthenticated}
                """)).hasMessageContaining("unknown persona 'othr'");
        assertThatThrownBy(() -> parse("""
                endpoints:
                  - endpoint: GET /items
                    expect: {owner: allowed, other: deny, anonymous: unauthenticated}
                """)).hasMessageContaining("unknown outcome 'allowed'");
        assertThatThrownBy(() -> parse("""
                endpoints:
                  - endpoint: GET /items
                    expct: {owner: allow, other: deny, anonymous: unauthenticated}
                """)).hasMessageContaining("unknown key 'expct'");
        assertThatThrownBy(() -> parse("""
                endpoints:
                  - endpoint: /items
                    expect: {owner: allow, other: deny, anonymous: unauthenticated}
                """)).hasMessageContaining("must look like 'GET /path/{var}'");
    }

    @Test
    void duplicateEndpointsAreRejected() {
        assertThatThrownBy(() -> parse("""
                endpoints:
                  - endpoint: GET /items
                    expect: {owner: allow, other: allow, anonymous: unauthenticated}
                  - endpoint: GET /items
                    expect: {owner: allow, other: allow, anonymous: unauthenticated}
                """)).hasMessageContaining("listed twice");
    }

    @Test
    void theLedgerApiPolicyIsValid() {
        Policy policy = PolicyLoader.load(Path.of("policies", "ledger-api.yaml"));

        assertThat(policy.personas()).containsOnlyKeys("user_a", "user_b", "admin", "anonymous");
        assertThat(policy.endpoints()).isNotEmpty();
    }
}
