package dev.authguard.testgen;

import dev.authguard.testgen.Policy.Persona;
import dev.authguard.testgen.Policy.Resource;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.stream.Collectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Executes checks over real HTTP. Logs in every persona once and resolves the policy's
 * resources before the first check. Only loopback targets are accepted: the generator never
 * sends requests to a system other than the local one under test.
 */
public final class Runner {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    private final URI baseUrl;
    private final Policy policy;
    private final HttpClient http;
    private final Map<String, String> tokens = new HashMap<>();
    private final Map<String, String> values = new LinkedHashMap<>();

    private Runner(URI baseUrl, Policy policy) {
        this.baseUrl = baseUrl;
        this.policy = policy;
        this.http = HttpClient.newBuilder().connectTimeout(TIMEOUT).followRedirects(HttpClient.Redirect.NEVER).build();
    }

    /** Checks the target is local, logs in every persona and resolves resources. */
    public static Runner connect(URI baseUrl, Policy policy) {
        requireLoopback(baseUrl);
        Runner runner = new Runner(baseUrl, policy);
        for (Persona persona : policy.personas().values()) {
            if (!persona.anonymous()) {
                runner.tokens.put(persona.name(), runner.login(persona));
            }
        }
        for (Resource resource : policy.resources().values()) {
            runner.values.put(resource.name(), runner.resolve(resource));
        }
        return runner;
    }

    /** Resolved resource values, for reports. */
    public Map<String, String> resolvedValues() {
        return Map.copyOf(values);
    }

    public CheckResult execute(Check check) {
        if (check.kind() == Check.Kind.COVERAGE) {
            return new CheckResult(check, -1, false, check.detail());
        }
        String path = Planner.expand(check.pathTemplate(),
                substituteAll(check.pathValues()), v -> URLEncoder.encode(v, StandardCharsets.UTF_8).replace("+", "%20"));
        String query = substituteAll(check.query()).entrySet().stream()
                .map(e -> enc(e.getKey()) + "=" + enc(e.getValue()))
                .collect(Collectors.joining("&"));
        String body = Template.substitute(check.body(), values);
        int status = send(check.method(), path + (query.isEmpty() ? "" : "?" + query), body, tokens.get(check.persona())).statusCode();
        boolean passed = check.expected().matches(status);
        String detail = "expected " + describe(check.expected()) + ", got " + status;
        return new CheckResult(check, status, passed, detail);
    }

    private String login(Persona persona) {
        String body = Template.substitute(policy.login().body(), Map.of("username", persona.username(), "password", persona.password()));
        HttpResponse<String> response = send(policy.login().method(), policy.login().path(), body, null);
        if (response.statusCode() / 100 != 2) {
            throw new IllegalStateException("login failed for persona " + persona.name() + ": HTTP " + response.statusCode());
        }
        return select(response.body(), policy.login().tokenField(), "login token for " + persona.name());
    }

    private String resolve(Resource resource) {
        HttpResponse<String> response = send("GET", Template.substitute(resource.get(), values), null, tokens.get(resource.as()));
        if (response.statusCode() / 100 != 2) {
            throw new IllegalStateException("resource " + resource.name() + ": GET " + resource.get() + " as " + resource.as()
                    + " returned HTTP " + response.statusCode());
        }
        return select(response.body(), resource.select(), "resource " + resource.name());
    }

    private HttpResponse<String> send(String method, String pathAndQuery, String body, String token) {
        HttpRequest.Builder request = HttpRequest.newBuilder(baseUrl.resolve(pathAndQuery))
                .timeout(TIMEOUT)
                .header("Accept", "application/json")
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (body != null) {
            request.header("Content-Type", "application/json");
        }
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        try {
            return http.send(request.build(), HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new IllegalStateException(method + " " + pathAndQuery + " failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
    }

    /** Dotted path into a JSON document: "access_token", "id", "0.id", "items.2.name". */
    static String select(String json, String path, String what) {
        JsonNode node = JSON.readTree(json);
        for (String segment : path.split("\\.")) {
            node = node.isArray() && segment.matches("\\d+") ? node.get(Integer.parseInt(segment)) : node.get(segment);
            if (node == null || node.isNull()) {
                throw new IllegalStateException(what + ": nothing at '" + path + "'");
            }
        }
        return node.isValueNode() ? node.asString() : node.toString();
    }

    static void requireLoopback(URI baseUrl) {
        try {
            if (baseUrl.getHost() == null || !InetAddress.getByName(baseUrl.getHost()).isLoopbackAddress()) {
                throw new IllegalArgumentException("refusing non-local target " + baseUrl + ": AuthGuard only tests localhost");
            }
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("refusing unresolvable target " + baseUrl, e);
        }
    }

    private Map<String, String> substituteAll(Map<String, String> templates) {
        Map<String, String> out = new LinkedHashMap<>();
        templates.forEach((k, v) -> out.put(k, Template.substitute(v, values)));
        return out;
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String describe(Outcome outcome) {
        return switch (outcome) {
            case ALLOW -> "allow (2xx)";
            case DENY -> "deny (403 or 404)";
            case UNAUTHENTICATED -> "unauthenticated (401)";
        };
    }
}
