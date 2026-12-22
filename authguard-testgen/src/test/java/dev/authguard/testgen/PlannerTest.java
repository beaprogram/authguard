package dev.authguard.testgen;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.testgen.Check.Kind;
import java.util.List;
import org.junit.jupiter.api.Test;

class PlannerTest {

    private static final Policy POLICY = PolicyLoaderTest.parse("""
            ignore:
              - endpoint: "* /error"
                reason: error page
              - endpoint: GET /gone
                reason: stale on purpose, for this test
            unlisted:
              path_values: {id: "7"}
              body: '{}'
              expect: {owner: deny, other: deny, anonymous: unauthenticated}
            endpoints:
              - endpoint: GET /items/{id}
                cases:
                  - name: owner's item
                    path: {id: "1"}
                    expect: {owner: allow, other: deny, anonymous: unauthenticated}
              - endpoint: DELETE /items/{id}
                path: {id: "1"}
                expect: {owner: allow, other: deny, anonymous: unauthenticated}
            """);

    private static final List<Endpoint> SERVED = List.of(
            new Endpoint("GET", "/items/{id}", "ItemController#get"),
            new Endpoint("PATCH", "/items/{id}/owner", "ItemController#transfer"),
            new Endpoint("*", "/error", "BasicErrorController#error"));

    @Test
    void policyCasesBecomeOneCheckPerPersona() {
        List<Check> checks = Planner.plan(POLICY, SERVED);

        assertThat(checks).filteredOn(c -> c.kind() == Kind.POLICY)
                .extracting(Check::displayName)
                .containsExactly(
                        "GET /items/{id} [owner's item] as owner -> allow",
                        "GET /items/{id} [owner's item] as other -> deny",
                        "GET /items/{id} [owner's item] as anonymous -> unauthenticated");
    }

    @Test
    void policyEntriesForEndpointsThatAreNotServedFailCoverage() {
        assertThat(Planner.plan(POLICY, SERVED)).filteredOn(c -> c.kind() == Kind.COVERAGE)
                .extracting(Check::endpoint)
                .contains("DELETE /items/{id}", "GET /gone");
    }

    @Test
    void servedEndpointsMissingFromThePolicyFailCoverageAndAreProbedDefaultDeny() {
        List<Check> checks = Planner.plan(POLICY, SERVED);

        assertThat(checks).filteredOn(c -> c.kind() == Kind.COVERAGE && c.endpoint().equals("PATCH /items/{id}/owner"))
                .singleElement().extracting(Check::detail).asString().contains("ItemController#transfer");
        assertThat(checks).filteredOn(c -> c.kind() == Kind.UNLISTED_PROBE)
                .allSatisfy(c -> {
                    assertThat(c.endpoint()).isEqualTo("PATCH /items/{id}/owner");
                    assertThat(c.pathValues()).containsEntry("id", "7");
                    assertThat(c.body()).isEqualTo("{}");
                })
                .extracting(Check::persona).containsExactly("owner", "other", "anonymous");
    }

    @Test
    void ignoredEndpointsProduceNoChecks() {
        assertThat(Planner.plan(POLICY, SERVED)).noneMatch(c -> c.endpoint().contains("/error"));
    }

    @Test
    void pathVariablesWithRegexAreExpanded() {
        assertThat(Planner.pathVariables("/a/{id}/b/{name:[a-z]+}")).containsExactly("id", "name");
        assertThat(Planner.expand("/a/{id}/b/{name:[a-z]+}", java.util.Map.of("id", "1", "name", "x"), v -> v)).isEqualTo("/a/1/b/x");
    }
}
