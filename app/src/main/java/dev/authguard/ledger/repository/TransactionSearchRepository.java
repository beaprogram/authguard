package dev.authguard.ledger.repository;

import dev.authguard.ledger.domain.LedgerTransaction;
import java.util.List;

/** Custom fragment: free-text search over transaction descriptions. */
public interface TransactionSearchRepository {

    /**
     * Transactions owned by {@code ownerId} whose description contains {@code text}
     * (case-insensitive, LIKE wildcards in {@code text} matched literally).
     */
    List<LedgerTransaction> searchOwnedByDescription(Long ownerId, String text, int limit);
}
