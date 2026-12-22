package dev.authguard.testgen;

import java.util.List;
import java.util.Map;

/** The parsed authorization policy. See authguard-testgen/README.md for the file format. */
public record Policy(
        String application,
        Map<String, Persona> personas,
        Login login,
        Map<String, Resource> resources,
        List<Ignore> ignore,
        Unlisted unlisted,
        List<EndpointPolicy> endpoints) {

    /** A caller. Without a username the persona sends no credentials (anonymous). */
    public record Persona(String name, String username, String password) {
        public boolean anonymous() {
            return username == null;
        }
    }

    /** How a persona obtains a bearer token. The body may use ${username} and ${password}. */
    public record Login(String method, String path, String body, String tokenField) {
    }

    /** A value looked up from the API at start-up, for example the id of user A's first account. */
    public record Resource(String name, String as, String get, String select) {
    }

    /** An endpoint that is deliberately not tested, with the reason. Method may be "*". */
    public record Ignore(String method, String path, String reason) {
        public boolean matches(Endpoint endpoint) {
            return ("*".equals(method) || method.equals(endpoint.method())) && path.equals(endpoint.path());
        }
    }

    /** Request to send to an endpoint: path variables, query parameters and a JSON body, all templated. */
    public record Request(Map<String, String> path, Map<String, String> query, String body) {
    }

    /** Expectations for endpoints that are served but missing from the policy (default deny). */
    public record Unlisted(Map<String, String> pathValues, String fallbackPathValue, String body, Map<String, Outcome> expect) {
    }

    public record Case(String name, Request request, Map<String, Outcome> expect) {
    }

    public record EndpointPolicy(String method, String path, List<Case> cases) {
        public String key() {
            return method + " " + path;
        }
    }
}
