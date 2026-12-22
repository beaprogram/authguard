package dev.authguard.testgen;

import java.util.Locale;

/** Expected result of a request, decisions D11: "deny" accepts 403 and 404. */
public enum Outcome {
    ALLOW,
    DENY,
    UNAUTHENTICATED;

    public boolean matches(int status) {
        return switch (this) {
            case ALLOW -> status >= 200 && status < 300;
            case DENY -> status == 403 || status == 404;
            case UNAUTHENTICATED -> status == 401;
        };
    }

    public String label() {
        return name().toLowerCase(Locale.ROOT);
    }

    static Outcome parse(String value, String where) {
        for (Outcome outcome : values()) {
            if (outcome.label().equals(value)) {
                return outcome;
            }
        }
        throw new PolicyException(where + ": unknown outcome '" + value + "' (use allow, deny or unauthenticated)");
    }
}
