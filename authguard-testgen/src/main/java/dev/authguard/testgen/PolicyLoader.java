package dev.authguard.testgen;

import dev.authguard.testgen.Policy.Case;
import dev.authguard.testgen.Policy.EndpointPolicy;
import dev.authguard.testgen.Policy.Ignore;
import dev.authguard.testgen.Policy.Login;
import dev.authguard.testgen.Policy.Persona;
import dev.authguard.testgen.Policy.Request;
import dev.authguard.testgen.Policy.Resource;
import dev.authguard.testgen.Policy.Unlisted;
import java.io.IOException;
import java.io.Reader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Loads and validates a policy file. Validation is strict: unknown keys, unknown personas,
 * unknown outcomes and cases that leave a persona out are errors, so a typo cannot quietly
 * skip a check.
 */
public final class PolicyLoader {

    private PolicyLoader() {
    }

    public static Policy load(Path file) {
        try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            Object root = new Yaml(new SafeConstructor(new LoaderOptions())).load(reader);
            return parse(root, file.toString());
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read policy " + file, e);
        }
    }

    public static Policy parse(String yaml) {
        return parse(new Yaml(new SafeConstructor(new LoaderOptions())).load(yaml), "<policy>");
    }

    static Policy parse(Object root, String source) {
        Map<String, Object> top = map(root, source);
        keys(top, source, Set.of("version", "application", "personas", "login", "resources", "ignore", "unlisted", "endpoints"),
                Set.of("version", "personas", "login", "endpoints"));
        if (!Integer.valueOf(1).equals(top.get("version"))) {
            throw new PolicyException(source + ": version must be 1");
        }

        Map<String, Persona> personas = new LinkedHashMap<>();
        map(top.get("personas"), source + ".personas").forEach((name, value) -> {
            String where = source + ".personas." + name;
            Map<String, Object> p = value == null ? Map.of() : map(value, where);
            keys(p, where, Set.of("username", "password"), Set.of());
            if (p.containsKey("username") != p.containsKey("password")) {
                throw new PolicyException(where + ": give both username and password, or neither (anonymous)");
            }
            personas.put(name, new Persona(name, str(p.get("username"), where), str(p.get("password"), where)));
        });
        if (personas.isEmpty()) {
            throw new PolicyException(source + ".personas: at least one persona is required");
        }

        Map<String, Object> l = map(top.get("login"), source + ".login");
        keys(l, source + ".login", Set.of("method", "path", "body", "token"), Set.of("method", "path", "body", "token"));
        Login login = new Login(str(l.get("method"), "login"), str(l.get("path"), "login"), str(l.get("body"), "login"), str(l.get("token"), "login"));

        Map<String, Resource> resources = new LinkedHashMap<>();
        if (top.get("resources") != null) {
            map(top.get("resources"), source + ".resources").forEach((name, value) -> {
                String where = source + ".resources." + name;
                Map<String, Object> r = map(value, where);
                keys(r, where, Set.of("as", "get", "select"), Set.of("as", "get", "select"));
                String as = str(r.get("as"), where);
                requirePersona(personas, as, where);
                resources.put(name, new Resource(name, as, str(r.get("get"), where), str(r.get("select"), where)));
            });
        }

        List<Ignore> ignore = new ArrayList<>();
        if (top.get("ignore") != null) {
            int i = 0;
            for (Object item : list(top.get("ignore"), source + ".ignore")) {
                String where = source + ".ignore[" + i++ + "]";
                Map<String, Object> m = map(item, where);
                keys(m, where, Set.of("endpoint", "reason"), Set.of("endpoint", "reason"));
                String[] endpoint = endpoint(str(m.get("endpoint"), where), where);
                ignore.add(new Ignore(endpoint[0], endpoint[1], str(m.get("reason"), where)));
            }
        }

        Unlisted unlisted = null;
        if (top.get("unlisted") != null) {
            String where = source + ".unlisted";
            Map<String, Object> u = map(top.get("unlisted"), where);
            keys(u, where, Set.of("path_values", "fallback_path_value", "body", "expect"), Set.of("expect"));
            unlisted = new Unlisted(strings(u.get("path_values"), where + ".path_values"),
                    u.get("fallback_path_value") == null ? "1" : String.valueOf(u.get("fallback_path_value")),
                    str(u.get("body"), where), expect(u.get("expect"), personas, where + ".expect", false));
        }

        List<EndpointPolicy> endpoints = new ArrayList<>();
        Set<String> seen = new java.util.HashSet<>();
        int i = 0;
        for (Object item : list(top.get("endpoints"), source + ".endpoints")) {
            String where = source + ".endpoints[" + i++ + "]";
            Map<String, Object> e = map(item, where);
            keys(e, where, Set.of("endpoint", "cases", "path", "query", "body", "expect"), Set.of("endpoint"));
            String[] endpoint = endpoint(str(e.get("endpoint"), where), where);
            where = where + " (" + endpoint[0] + " " + endpoint[1] + ")";
            if (!seen.add(endpoint[0] + " " + endpoint[1])) {
                throw new PolicyException(where + ": endpoint listed twice");
            }
            List<Case> cases = new ArrayList<>();
            if (e.containsKey("cases")) {
                if (e.containsKey("expect") || e.containsKey("path") || e.containsKey("query") || e.containsKey("body")) {
                    throw new PolicyException(where + ": use either 'cases' or a single path/query/body/expect, not both");
                }
                int c = 0;
                for (Object caseItem : list(e.get("cases"), where + ".cases")) {
                    String caseWhere = where + ".cases[" + c++ + "]";
                    Map<String, Object> cm = map(caseItem, caseWhere);
                    keys(cm, caseWhere, Set.of("name", "path", "query", "body", "expect"), Set.of("name", "expect"));
                    cases.add(caseOf(str(cm.get("name"), caseWhere), cm, personas, caseWhere));
                }
            } else {
                cases.add(caseOf("default", e, personas, where));
            }
            if (cases.isEmpty()) {
                throw new PolicyException(where + ": no cases");
            }
            endpoints.add(new EndpointPolicy(endpoint[0], endpoint[1], List.copyOf(cases)));
        }

        return new Policy(str(top.get("application"), source), Map.copyOf(personas), login, Map.copyOf(resources),
                List.copyOf(ignore), unlisted, List.copyOf(endpoints));
    }

    private static Case caseOf(String name, Map<String, Object> m, Map<String, Persona> personas, String where) {
        if (!m.containsKey("expect")) {
            throw new PolicyException(where + ": missing 'expect'");
        }
        Request request = new Request(strings(m.get("path"), where + ".path"), strings(m.get("query"), where + ".query"), str(m.get("body"), where));
        return new Case(name, request, expect(m.get("expect"), personas, where + ".expect", true));
    }

    private static Map<String, Outcome> expect(Object value, Map<String, Persona> personas, String where, boolean everyPersona) {
        Map<String, Outcome> expect = new LinkedHashMap<>();
        map(value, where).forEach((persona, outcome) -> {
            requirePersona(personas, persona, where);
            expect.put(persona, Outcome.parse(String.valueOf(outcome), where + "." + persona));
        });
        if (everyPersona) {
            List<String> missing = personas.keySet().stream().filter(p -> !expect.containsKey(p)).toList();
            if (!missing.isEmpty()) {
                throw new PolicyException(where + ": no expectation for " + missing + " (every case covers every persona)");
            }
        }
        Map<String, Outcome> ordered = new LinkedHashMap<>();
        personas.keySet().stream().filter(expect::containsKey).forEach(p -> ordered.put(p, expect.get(p)));
        return ordered;
    }

    private static String[] endpoint(String value, String where) {
        String[] parts = value.trim().split("\\s+");
        if (parts.length != 2 || !parts[1].startsWith("/")) {
            throw new PolicyException(where + ": endpoint must look like 'GET /path/{var}', got '" + value + "'");
        }
        return parts;
    }

    private static void requirePersona(Map<String, Persona> personas, String name, String where) {
        if (!personas.containsKey(name)) {
            throw new PolicyException(where + ": unknown persona '" + name + "'");
        }
    }

    private static void keys(Map<String, Object> m, String where, Set<String> allowed, Set<String> required) {
        for (String key : m.keySet()) {
            if (!allowed.contains(key)) {
                throw new PolicyException(where + ": unknown key '" + key + "'");
            }
        }
        for (String key : required) {
            if (!m.containsKey(key)) {
                throw new PolicyException(where + ": missing '" + key + "'");
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value, String where) {
        if (!(value instanceof Map<?, ?> m)) {
            throw new PolicyException(where + ": expected a mapping");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        m.forEach((k, v) -> out.put(String.valueOf(k), v));
        return out;
    }

    private static List<Object> list(Object value, String where) {
        if (!(value instanceof List<?> l)) {
            throw new PolicyException(where + ": expected a list");
        }
        return new ArrayList<>(l);
    }

    private static Map<String, String> strings(Object value, String where) {
        Map<String, String> out = new LinkedHashMap<>();
        if (value != null) {
            map(value, where).forEach((k, v) -> out.put(k, String.valueOf(v)));
        }
        return out;
    }

    private static String str(Object value, String where) {
        if (value == null) {
            return null;
        }
        if (value instanceof Map || value instanceof List) {
            throw new PolicyException(where + ": expected a string");
        }
        return String.valueOf(value);
    }
}
