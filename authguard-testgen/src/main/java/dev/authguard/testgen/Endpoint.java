package dev.authguard.testgen;

/**
 * One served endpoint: an HTTP method (or {@code *} when the mapping accepts any method) and a
 * path pattern such as {@code /api/accounts/{id}}.
 */
public record Endpoint(String method, String path, String handler) {

    public String key() {
        return method + " " + path;
    }
}
