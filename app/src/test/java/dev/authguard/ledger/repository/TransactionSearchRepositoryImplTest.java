package dev.authguard.ledger.repository;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class TransactionSearchRepositoryImplTest {

    @Test
    void escapesLikeWildcardsAndTheEscapeCharacter() {
        assertThat(TransactionSearchRepositoryImpl.escapeLike("50%_off\\now")).isEqualTo("50\\%\\_off\\\\now");
    }

    @Test
    void leavesQuotesAloneBecauseTheyAreBoundNotConcatenated() {
        assertThat(TransactionSearchRepositoryImpl.escapeLike("' OR '1'='1")).isEqualTo("' OR '1'='1");
    }
}
