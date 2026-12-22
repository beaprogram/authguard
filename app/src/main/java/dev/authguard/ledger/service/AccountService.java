package dev.authguard.ledger.service;

import dev.authguard.ledger.domain.Account;
import dev.authguard.ledger.domain.AppUser;
import dev.authguard.ledger.repository.AccountRepository;
import dev.authguard.ledger.repository.UserRepository;
import dev.authguard.ledger.security.AuthenticatedUser;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AccountService {

    private final AccountRepository accounts;
    private final UserRepository users;
    private final OwnershipGuard ownershipGuard;

    public AccountService(AccountRepository accounts, UserRepository users, OwnershipGuard ownershipGuard) {
        this.accounts = accounts;
        this.users = users;
        this.ownershipGuard = ownershipGuard;
    }

    @Transactional(readOnly = true)
    public List<Account> listOwn(AuthenticatedUser caller) {
        return accounts.findByOwner_IdOrderByIdAsc(caller.id());
    }

    @Transactional(readOnly = true)
    public Account getOwn(long accountId, AuthenticatedUser caller) {
        return ownershipGuard.ownedAccount(accountId, caller);
    }

    /** The owner is always the caller; it is never taken from the request. */
    @OwnershipExempt("references the caller's own user row by the authenticated id")
    @Transactional
    public Account create(AuthenticatedUser caller, String name, String currency) {
        AppUser owner = users.getReferenceById(caller.id());
        return accounts.save(new Account(owner, name, currency));
    }

    /** Admin-only view across all users. Method security repeats the URL rule (defense in depth). */
    @PreAuthorize("hasRole('ADMIN')")
    @Transactional(readOnly = true)
    public List<Account> listAll() {
        return accounts.findAllByOrderByIdAsc();
    }
}
