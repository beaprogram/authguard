package dev.authguard.testgen;

import java.util.Map;

/**
 * One generated check. POLICY checks come from the policy file; UNLISTED_PROBE checks send the
 * policy's default-deny expectations to an endpoint the policy does not list; COVERAGE checks
 * fail when the policy and the served endpoints disagree.
 */
public record Check(
        Kind kind,
        String endpoint,
        String caseName,
        String persona,
        Outcome expected,
        String method,
        String pathTemplate,
        Map<String, String> pathValues,
        Map<String, String> query,
        String body,
        String detail) {

    public enum Kind { POLICY, UNLISTED_PROBE, COVERAGE }

    public String displayName() {
        return switch (kind) {
            case COVERAGE -> "coverage: " + endpoint + ": " + detail;
            case POLICY -> endpoint + " [" + caseName + "] as " + persona + " -> " + expected.label();
            case UNLISTED_PROBE -> endpoint + " [unlisted, default deny] as " + persona + " -> " + expected.label();
        };
    }
}
