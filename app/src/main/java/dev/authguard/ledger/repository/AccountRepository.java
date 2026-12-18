package dev.authguard.ledger.repository;

import dev.authguard.ledger.domain.Account;
import jakarta.persistence.LockModeType;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;

public interface AccountRepository extends JpaRepository<Account, Long> {

    List<Account> findByOwner_IdOrderByIdAsc(Long ownerId);

    List<Account> findAllByOrderByIdAsc();

    /** Row lock (SELECT ... FOR UPDATE) so concurrent balance changes serialize. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select a from Account a where a.id = :id")
    Optional<Account> findByIdForUpdate(Long id);
}
