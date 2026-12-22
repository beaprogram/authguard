package dev.authguard.testgen;

/** Outcome of one check. Status is -1 for coverage checks, which send no request. */
public record CheckResult(Check check, int status, boolean passed, String detail) {
}
