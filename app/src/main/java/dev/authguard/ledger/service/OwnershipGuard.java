package dev.authguard.ledger.service;

import dev.authguard.ledger.domain.Account;
import dev.authguard.ledger.repository.AccountRepository;
import dev.authguard.ledger.security.AuthenticatedUser;
import java.util.Optional;
import org.springframework.stereotype.Component;

/**
 * The one place that turns "account id from the request" into "account the caller owns".
 *
 * <p>Convention enforced by AuthGuard (Phase 3): service code that loads an account by an id
 * that came from a request goes through this guard. Not-found and not-owned both raise
 * {@link NotFoundException}, so responses do not reveal which ids exist.
 */
@Component
public class OwnershipGuard {

    private final AccountRepository accounts;

    public OwnershipGuard(AccountRepository accounts) {
        this.accounts = accounts;
    }

    public Account ownedAccount(long accountId, AuthenticatedUser caller) {
        return requireOwned(accounts.findById(accountId), caller);
    }

    /** As {@link #ownedAccount} but takes a row lock; call inside a transaction. */
    public Account ownedAccountForUpdate(long accountId, AuthenticatedUser caller) {
        return requireOwned(accounts.findByIdForUpdate(accountId), caller);
    }

    private static Account requireOwned(Optional<Account> account, AuthenticatedUser caller) {
        return account
                .filter(a -> a.getOwnerId() == caller.id())
                .orElseThrow(() -> new NotFoundException("Account not found"));
    }
}
