package dev.authguard.testgen;

import dev.authguard.testgen.Check.Kind;
import dev.authguard.testgen.Policy.Case;
import dev.authguard.testgen.Policy.EndpointPolicy;
import dev.authguard.testgen.Policy.Ignore;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Turns a policy and the served endpoints into an ordered list of checks. Pure: no I/O. */
public final class Planner {

    private static final Pattern PATH_VARIABLE = Pattern.compile("\\{([^}/:]+)(?::[^}]*)?}");
    private static final Set<String> BODY_METHODS = Set.of("POST", "PUT", "PATCH");

    private Planner() {
    }

    public static List<Check> plan(Policy policy, List<Endpoint> served) {
        List<Endpoint> tested = served.stream()
                .filter(e -> policy.ignore().stream().noneMatch(i -> i.matches(e)))
                .toList();
        Set<String> servedKeys = tested.stream().map(Endpoint::key).collect(Collectors.toSet());
        Set<String> policyKeys = policy.endpoints().stream().map(EndpointPolicy::key).collect(Collectors.toSet());
        List<Check> checks = new ArrayList<>();

        for (Ignore ignore : policy.ignore()) {
            if (served.stream().noneMatch(ignore::matches)) {
                checks.add(coverage(ignore.method() + " " + ignore.path(), "ignore entry matches no served endpoint"));
            }
        }

        for (EndpointPolicy endpoint : policy.endpoints()) {
            if (!servedKeys.contains(endpoint.key())) {
                checks.add(coverage(endpoint.key(), "listed in the policy but not served by the application"));
                continue;
            }
            for (Case c : endpoint.cases()) {
                c.expect().forEach((persona, outcome) -> checks.add(new Check(Kind.POLICY, endpoint.key(), c.name(), persona, outcome,
                        endpoint.method(), endpoint.path(), c.request().path(), c.request().query(), c.request().body(), null)));
            }
        }

        List<Endpoint> unlisted = tested.stream()
                .filter(e -> !policyKeys.contains(e.key()))
                .sorted(Comparator.comparing(Endpoint::path).thenComparing(Endpoint::method))
                .toList();
        for (Endpoint endpoint : unlisted) {
            checks.add(coverage(endpoint.key(), "served but not in the policy (handler " + endpoint.handler() + ")"));
            if (policy.unlisted() == null) {
                continue;
            }
            String method = "*".equals(endpoint.method()) ? "GET" : endpoint.method();
            Map<String, String> pathValues = new LinkedHashMap<>();
            for (String variable : pathVariables(endpoint.path())) {
                pathValues.put(variable, policy.unlisted().pathValues().getOrDefault(variable, policy.unlisted().fallbackPathValue()));
            }
            String body = BODY_METHODS.contains(method) ? (policy.unlisted().body() == null ? "{}" : policy.unlisted().body()) : null;
            policy.unlisted().expect().forEach((persona, outcome) -> checks.add(new Check(Kind.UNLISTED_PROBE, endpoint.key(), "unlisted",
                    persona, outcome, method, endpoint.path(), pathValues, Map.of(), body, null)));
        }
        return List.copyOf(checks);
    }

    static List<String> pathVariables(String pattern) {
        List<String> names = new ArrayList<>();
        Matcher m = PATH_VARIABLE.matcher(pattern);
        while (m.find()) {
            names.add(m.group(1));
        }
        return names;
    }

    /** Replaces {name} and {name:regex} with the given (already substituted) values. */
    static String expand(String pattern, Map<String, String> values, java.util.function.UnaryOperator<String> encode) {
        Matcher m = PATH_VARIABLE.matcher(pattern);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String value = values.get(m.group(1));
            if (value == null) {
                throw new IllegalStateException("no value for path variable {" + m.group(1) + "} in " + pattern);
            }
            m.appendReplacement(out, Matcher.quoteReplacement(encode.apply(value)));
        }
        m.appendTail(out);
        return out.toString();
    }

    private static Check coverage(String endpoint, String detail) {
        return new Check(Kind.COVERAGE, endpoint, null, null, null, null, null, Map.of(), Map.of(), null, detail);
    }
}
