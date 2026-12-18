package dev.authguard.ledger.repository;

import dev.authguard.ledger.domain.LedgerTransaction;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.util.List;

class TransactionSearchRepositoryImpl implements TransactionSearchRepository {

    // Native SQL on purpose: Postgres ILIKE with an explicit ESCAPE clause.
    // User input is only ever passed as a bind parameter, never concatenated.
    private static final String SEARCH_SQL = """
            select t.* from ledger_transaction t
            join account a on a.id = t.account_id
            where a.owner_id = :ownerId
              and t.description ilike :pattern escape '\\'
            order by t.created_at desc, t.id desc
            limit :limit
            """;

    @PersistenceContext
    private EntityManager entityManager;

    @Override
    @SuppressWarnings("unchecked")
    public List<LedgerTransaction> searchOwnedByDescription(Long ownerId, String text, int limit) {
        return entityManager.createNativeQuery(SEARCH_SQL, LedgerTransaction.class)
                .setParameter("ownerId", ownerId)
                .setParameter("pattern", "%" + escapeLike(text) + "%")
                .setParameter("limit", limit)
                .getResultList();
    }

    /** Make %, _ and \ match literally so a search for "%" does not mean "everything". */
    static String escapeLike(String text) {
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
