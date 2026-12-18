package dev.authguard.ledger.security;

import dev.authguard.ledger.domain.Role;

/**
 * The caller, as proven by a validated access token. Controllers receive it as a method
 * parameter and pass it to services, which use it for ownership checks.
 */
public record AuthenticatedUser(long id, String username, Role role) {

    public boolean isAdmin() {
        return role == Role.ADMIN;
    }
}
