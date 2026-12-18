package dev.authguard.ledger.service;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.domain.TransactionType;
import dev.authguard.ledger.security.AuthenticatedUser;
import dev.authguard.ledger.support.Fixtures;
import dev.authguard.ledger.support.IntegrationTest;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

/** Race conditions on balances (CWE-362): row locks serialize concurrent withdrawals. */
class ConcurrentWithdrawalIT extends IntegrationTest {

    @Autowired
    private TransactionService transactionService;

    @Test
    void concurrentWithdrawalsNeverOverdraw() throws Exception {
        AuthenticatedUser alice = Fixtures.principal(fx.alice);
        long accountId = fx.aliceAccount.getId();
        int attempts = 20;
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Boolean>> results = new ArrayList<>();

        try (ExecutorService pool = Executors.newFixedThreadPool(attempts)) {
            for (int i = 0; i < attempts; i++) {
                results.add(pool.submit(() -> {
                    start.await();
                    try {
                        transactionService.post(accountId, alice, TransactionType.WITHDRAWAL,
                                new BigDecimal("10.00"), "race");
                        return true;
                    } catch (InsufficientFundsException e) {
                        return false;
                    }
                }));
            }
            start.countDown();
            long succeeded = 0;
            for (Future<Boolean> result : results) {
                if (result.get()) {
                    succeeded++;
                }
            }

            // Balance 100.00, 20 attempts of 10.00: exactly 10 can succeed.
            assertThat(succeeded).isEqualTo(10);
            assertThat(fx.balanceOf(fx.aliceAccount)).isEqualByComparingTo("0.00");
        }
    }
}
