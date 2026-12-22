package dev.authguard.testgen;

/** The policy file is invalid. */
public class PolicyException extends RuntimeException {

    public PolicyException(String message) {
        super(message);
    }
}
