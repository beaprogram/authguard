package dev.authguard.testgen.ledger;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

import dev.authguard.ledger.LedgerApiApplication;
import dev.authguard.testgen.Check;
import dev.authguard.testgen.CheckResult;
import dev.authguard.testgen.Planner;
import dev.authguard.testgen.Policy;
import dev.authguard.testgen.PolicyLoader;
import dev.authguard.testgen.Report;
import dev.authguard.testgen.Runner;
import dev.authguard.testgen.SpringMvcEndpoints;
import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

/**
 * The generated authorization suite for ledger-api. Nothing here names an endpoint: the checks
 * come from the endpoints the running app routes and from policies/ledger-api.yaml.
 *
 * <p>Runs the real application on a random localhost port with the dev seed (alice, bob, admin)
 * and PostgreSQL in Testcontainers, then sends one HTTP request per endpoint, case and persona.
 * Writes target/authguard/authz-results.json.
 */
@SpringBootTest(classes = LedgerApiApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("dev")
@Import(PinnedPostgres.class)
class LedgerApiAuthorizationIT {

    static final Path POLICY = Path.of("policies", "ledger-api.yaml");
    static final Path REPORT = Path.of("target", "authguard", "authz-results.json");

    @LocalServerPort
    int port;

    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    RequestMappingHandlerMapping handlerMapping;

    @TestFactory
    Stream<DynamicTest> generatedAuthorizationChecks() {
        Policy policy = PolicyLoader.load(POLICY);
        List<Check> checks = Planner.plan(policy, SpringMvcEndpoints.discover(handlerMapping));
        Runner runner = Runner.connect(URI.create("http://127.0.0.1:" + port + "/"), policy);
        List<CheckResult> results = new CopyOnWriteArrayList<>();

        Stream<DynamicTest> generated = checks.stream().map(check -> dynamicTest(check.displayName(), () -> {
            CheckResult result = runner.execute(check);
            results.add(result);
            assertTrue(result.passed(), result.detail());
        }));
        Stream<DynamicTest> report = Stream.of(dynamicTest("write " + REPORT, () -> Report.write(REPORT, policy.application(), results)));
        return Stream.concat(generated, report);
    }
}
