package dev.authguard.rules.fixtures.common;

/** A request body with a privileged field. */
public record ProfileUpdate(String displayName, Role role) {
}
