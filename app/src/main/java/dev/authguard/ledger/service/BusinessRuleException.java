package dev.authguard.ledger.service;

/** A well-formed request that breaks a business rule (for example a currency mismatch). */
public class BusinessRuleException extends RuntimeException {

    public BusinessRuleException(String message) {
        super(message);
    }
}
