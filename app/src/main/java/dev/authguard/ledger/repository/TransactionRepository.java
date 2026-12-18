package dev.authguard.ledger.repository;

import dev.authguard.ledger.domain.LedgerTransaction;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

public interface TransactionRepository extends JpaRepository<LedgerTransaction, Long>, TransactionSearchRepository {

    Page<LedgerTransaction> findByAccount_IdOrderByCreatedAtDescIdDesc(Long accountId, Pageable pageable);

    @Query("""
            select t from LedgerTransaction t
            where t.account.owner.id = :ownerId
            order by t.createdAt desc, t.id desc
            """)
    Page<LedgerTransaction> findAllOwnedBy(Long ownerId, Pageable pageable);
}
