package dev.authguard.ledger.api;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.support.IntegrationTest;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** Only the health endpoint is exposed, and it reveals no details (CWE-200). */
class ActuatorExposureIT extends IntegrationTest {

    @Test
    void healthIsPublicAndTerse() {
        MvcTestResult result = getAnonymous("/actuator/health");

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$.status").isEqualTo("UP");
        // Probe group names are fine; component details (database, disk, versions) are not.
        assertThat(body(result)).doesNotContain("components", "details", "db", "diskSpace", "postgres", "version");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/actuator/env", "/actuator/heapdump", "/actuator/beans", "/actuator/mappings",
            "/actuator/configprops", "/actuator/loggers", "/actuator/threaddump", "/actuator"})
    void sensitiveEndpointsAreNotReachableEvenByAdmin(String path) {
        assertThat(getAnonymous(path).getResponse().getStatus()).isIn(401, 403, 404);
        assertThat(getAs(fx.admin, path).getResponse().getStatus()).isIn(403, 404);
    }
}
