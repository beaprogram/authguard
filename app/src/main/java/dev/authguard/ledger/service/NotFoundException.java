package dev.authguard.ledger.service;

/**
 * The resource does not exist OR the caller may not see it. The two cases are deliberately
 * indistinguishable so callers cannot probe which IDs exist.
 */
public class NotFoundException extends RuntimeException {

    public NotFoundException(String message) {
        super(message);
    }
}
