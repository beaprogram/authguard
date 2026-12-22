package dev.authguard.ledger.service;

import dev.authguard.ledger.domain.Account;
import dev.authguard.ledger.domain.LedgerTransaction;
import dev.authguard.ledger.domain.TransactionType;
import dev.authguard.ledger.repository.AccountRepository;
import dev.authguard.ledger.repository.TransactionRepository;
import dev.authguard.ledger.security.AuthenticatedUser;
import java.math.BigDecimal;
import java.util.List;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TransactionService {

    public static final int SEARCH_LIMIT = 50;

    private final TransactionRepository transactions;
    private final AccountRepository accounts;
    private final OwnershipGuard ownershipGuard;

    public TransactionService(TransactionRepository transactions, AccountRepository accounts,
                              OwnershipGuard ownershipGuard) {
        this.transactions = transactions;
        this.accounts = accounts;
        this.ownershipGuard = ownershipGuard;
    }

    @Transactional(readOnly = true)
    public Page<LedgerTransaction> listForAccount(long accountId, AuthenticatedUser caller, int page, int size) {
        Account account = ownershipGuard.ownedAccount(accountId, caller);
        return transactions.findByAccount_IdOrderByCreatedAtDescIdDesc(account.getId(), PageRequest.of(page, size));
    }

    /**
     * All of the caller's transactions, optionally narrowed to one account. The filter is
     * checked through the ownership guard; it can never widen the result to someone else's data.
     */
    @Transactional(readOnly = true)
    public Page<LedgerTransaction> listOwn(Long accountIdFilter, AuthenticatedUser caller, int page, int size) {
        if (accountIdFilter != null) {
            return listForAccount(accountIdFilter, caller, page, size);
        }
        return transactions.findAllOwnedBy(caller.id(), PageRequest.of(page, size));
    }

    @Transactional(readOnly = true)
    public List<LedgerTransaction> search(String text, AuthenticatedUser caller) {
        return transactions.searchOwnedByDescription(caller.id(), text, SEARCH_LIMIT);
    }

    /** Deposit into or withdraw from one of the caller's accounts. */
    @Transactional
    public LedgerTransaction post(long accountId, AuthenticatedUser caller, TransactionType type,
                                  BigDecimal amount, String description) {
        Account account = ownershipGuard.ownedAccountForUpdate(accountId, caller);
        switch (type) {
            case DEPOSIT -> account.credit(amount);
            case WITHDRAWAL -> {
                requireFunds(account, amount);
                account.debit(amount);
            }
            default -> throw new BusinessRuleException("Only DEPOSIT and WITHDRAWAL can be posted directly");
        }
        return transactions.save(new LedgerTransaction(account, type, amount, description, null));
    }

    /**
     * Move money from an account the caller owns to any existing account with the same currency.
     * Both rows are locked in ascending id order so two opposite transfers cannot deadlock.
     */
    @Transactional
    public LedgerTransaction transfer(AuthenticatedUser caller, long fromAccountId, long toAccountId,
                                      BigDecimal amount, String description) {
        if (fromAccountId == toAccountId) {
            throw new BusinessRuleException("Source and destination must differ");
        }
        Account from;
        Account to;
        if (fromAccountId < toAccountId) {
            from = ownershipGuard.ownedAccountForUpdate(fromAccountId, caller);
            to = lockDestination(toAccountId);
        } else {
            to = lockDestination(toAccountId);
            from = ownershipGuard.ownedAccountForUpdate(fromAccountId, caller);
        }
        if (!from.getCurrency().equals(to.getCurrency())) {
            throw new BusinessRuleException("Currency mismatch");
        }
        requireFunds(from, amount);
        from.debit(amount);
        to.credit(amount);
        transactions.save(new LedgerTransaction(to, TransactionType.TRANSFER_IN, amount, description, from.getId()));
        return transactions.save(new LedgerTransaction(from, TransactionType.TRANSFER_OUT, amount, description, to.getId()));
    }

    /** The destination may belong to anyone, so it is not an ownership-guarded load. */
    @OwnershipExempt("transfer destination may belong to another user; only its currency is read and it is credited")
    private Account lockDestination(long accountId) {
        return accounts.findByIdForUpdate(accountId)
                .orElseThrow(() -> new NotFoundException("Account not found"));
    }

    private static void requireFunds(Account account, BigDecimal amount) {
        if (account.getBalance().compareTo(amount) < 0) {
            throw new InsufficientFundsException();
        }
    }
}
