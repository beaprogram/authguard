package dev.authguard.testgen;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Runs the generator end to end against a tiny HTTP app on 127.0.0.1, once with a correct
 * ownership check and once with an IDOR: the generated checks must pass on the first and
 * flag exactly the IDOR on the second.
 */
class RunnerTest {

    private static final Policy POLICY = PolicyLoaderTest.parse("""
            resources:
              owner_item: {as: owner, get: /items, select: 0.id}
            endpoints:
              - endpoint: GET /items
                expect: {owner: allow, other: allow, anonymous: unauthenticated}
              - endpoint: GET /items/{id}
                cases:
                  - name: owner's item
                    path: {id: "${owner_item}"}
                    expect: {owner: allow, other: deny, anonymous: unauthenticated}
            """);

    private static final List<Endpoint> SERVED = List.of(
            new Endpoint("GET", "/items", "toy#list"),
            new Endpoint("GET", "/items/{id}", "toy#get"));

    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void correctAppPassesEveryCheck() throws IOException {
        List<CheckResult> results = run(true);

        assertThat(results).hasSize(6).allMatch(CheckResult::passed);
    }

    @Test
    void idorIsFlaggedAndNothingElse() throws IOException {
        List<CheckResult> results = run(false);

        assertThat(results).filteredOn(r -> !r.passed())
                .singleElement()
                .satisfies(r -> {
                    assertThat(r.check().displayName()).isEqualTo("GET /items/{id} [owner's item] as other -> deny");
                    assertThat(r.status()).isEqualTo(200);
                    assertThat(r.detail()).isEqualTo("expected deny (403 or 404), got 200");
                });
    }

    @Test
    void nonLocalTargetsAreRefused() {
        assertThatThrownBy(() -> Runner.requireLoopback(URI.create("http://192.0.2.10:8080/")))
                .hasMessageContaining("only tests localhost");
    }

    @Test
    void selectReadsDottedPaths() {
        assertThat(Runner.select("[{\"id\": 3}]", "0.id", "t")).isEqualTo("3");
        assertThat(Runner.select("{\"access_token\": \"x\"}", "access_token", "t")).isEqualTo("x");
        assertThatThrownBy(() -> Runner.select("{}", "id", "thing")).hasMessageContaining("thing: nothing at 'id'");
    }

    private List<CheckResult> run(boolean checkOwnership) throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> handle(exchange, checkOwnership));
        server.start();
        Runner runner = Runner.connect(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/"), POLICY);
        return Planner.plan(POLICY, SERVED).stream().map(runner::execute).toList();
    }

    /** Users alice and bob own item 1 and item 2. Tokens are the username. */
    private static void handle(HttpExchange exchange, boolean checkOwnership) throws IOException {
        Map<String, String> owners = Map.of("1", "alice", "2", "bob");
        String path = exchange.getRequestURI().getPath();
        if (path.equals("/login")) {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String user = body.contains("alice") ? "alice" : "bob";
            respond(exchange, 200, "{\"access_token\": \"" + user + "\"}");
            return;
        }
        String auth = exchange.getRequestHeaders().getFirst("Authorization");
        if (auth == null) {
            respond(exchange, 401, "{}");
            return;
        }
        String caller = auth.substring("Bearer ".length());
        if (path.equals("/items")) {
            String own = owners.entrySet().stream().filter(e -> e.getValue().equals(caller)).map(Map.Entry::getKey).findFirst().orElseThrow();
            respond(exchange, 200, "[{\"id\": " + own + "}]");
            return;
        }
        String id = path.substring("/items/".length());
        boolean visible = owners.containsKey(id) && (!checkOwnership || owners.get(id).equals(caller));
        respond(exchange, visible ? 200 : 404, visible ? "{\"id\": " + id + "}" : "{}");
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
