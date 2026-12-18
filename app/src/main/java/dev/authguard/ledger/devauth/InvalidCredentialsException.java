package dev.authguard.ledger.devauth;

/** Same exception, same message, for "unknown user" and "wrong password". */
public class InvalidCredentialsException extends RuntimeException {

    public InvalidCredentialsException() {
        super("Invalid username or password");
    }
}
