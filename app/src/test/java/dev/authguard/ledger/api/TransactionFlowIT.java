package dev.authguard.ledger.api;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** Business rules, input validation, pagination limits and SQL injection resistance. */
class TransactionFlowIT extends IntegrationTest {

    private MvcTestResult deposit(String amount, String description) {
        return postAs(fx.alice, "/api/accounts/{id}/transactions", """
                {"type": "DEPOSIT", "amount": %s, "description": "%s"}
                """.formatted(amount, description), fx.aliceAccount.getId());
    }

    @Test
    void depositIncreasesBalance() {
        assertThat(deposit("25.50", "salary")).hasStatus(HttpStatus.CREATED);
        assertThat(fx.balanceOf(fx.aliceAccount)).isEqualByComparingTo("125.50");
    }

    @Test
    void overdraftIsRefused() {
        MvcTestResult result = postAs(fx.alice, "/api/accounts/{id}/transactions", """
                {"type": "WITHDRAWAL", "amount": 100.01}
                """, fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.CONFLICT);
        assertThat(fx.balanceOf(fx.aliceAccount)).isEqualByComparingTo("100.00");
    }

    @ParameterizedTest
    @ValueSource(strings = {"-10.00", "0", "0.001", "1e400"})
    void nonPositiveOrMalformedAmountsAreRejected(String amount) {
        MvcTestResult result = postAs(fx.alice, "/api/accounts/{id}/transactions", """
                {"type": "DEPOSIT", "amount": %s}
                """.formatted(amount), fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.BAD_REQUEST);
        assertThat(fx.balanceOf(fx.aliceAccount)).isEqualByComparingTo("100.00");
    }

    @Test
    void negativeTransferCannotPullMoneyFromDestination() {
        MvcTestResult result = postAs(fx.alice, "/api/transfers", """
                {"fromAccountId": %d, "toAccountId": %d, "amount": -50.00}
                """.formatted(fx.aliceAccount.getId(), fx.bobAccount.getId()));

        assertThat(result).hasStatus(HttpStatus.BAD_REQUEST);
        assertThat(fx.balanceOf(fx.bobAccount)).isEqualByComparingTo("50.00");
    }

    @Test
    void transferMovesMoneyToAnotherUsersAccount() {
        MvcTestResult result = postAs(fx.alice, "/api/transfers", """
                {"fromAccountId": %d, "toAccountId": %d, "amount": 30.00, "description": "rent"}
                """.formatted(fx.aliceAccount.getId(), fx.bobAccount.getId()));

        assertThat(result).hasStatus(HttpStatus.CREATED);
        assertThat(fx.balanceOf(fx.aliceAccount)).isEqualByComparingTo("70.00");
        assertThat(fx.balanceOf(fx.bobAccount)).isEqualByComparingTo("80.00");
    }

    @Test
    void transferBetweenCurrenciesIsRefused() {
        MvcTestResult result = postAs(fx.alice, "/api/transfers", """
                {"fromAccountId": %d, "toAccountId": %d, "amount": 1.00}
                """.formatted(fx.aliceAccount.getId(), fx.aliceUsdAccount.getId()));

        assertThat(result).hasStatus(HttpStatus.UNPROCESSABLE_CONTENT);
    }

    @ParameterizedTest
    @ValueSource(strings = {"size=101", "size=0", "size=100000", "page=-1"})
    void pageParametersAreBounded(String query) {
        assertThat(getAs(fx.alice, "/api/transactions?" + query)).hasStatus(HttpStatus.BAD_REQUEST);
        assertThat(getAs(fx.alice, "/api/accounts/{id}/transactions?" + query, fx.aliceAccount.getId()))
                .hasStatus(HttpStatus.BAD_REQUEST);
    }

    @Test
    void searchFindsOwnTransactionsOnly() {
        deposit("1.00", "coffee alice");
        postAs(fx.bob, "/api/accounts/{id}/transactions", """
                {"type": "DEPOSIT", "amount": 1.00, "description": "coffee bob"}
                """, fx.bobAccount.getId());

        MvcTestResult result = getAs(fx.alice, "/api/transactions/search?q={q}", "coffee");

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$[*].description").asArray().containsExactly("coffee alice");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "' OR '1'='1",
            "%' OR 1=1 --",
            "x'; drop table account; --",
            "' UNION SELECT * FROM ledger_transaction --"})
    void searchIsNotInjectable(String payload) {
        deposit("1.00", "alice only");
        postAs(fx.bob, "/api/accounts/{id}/transactions", """
                {"type": "DEPOSIT", "amount": 1.00, "description": "bob secret"}
                """, fx.bobAccount.getId());

        MvcTestResult result = getAs(fx.alice, "/api/transactions/search?q={q}", payload);

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(body(result)).doesNotContain("bob secret");
        assertThat(fx.balanceOf(fx.bobAccount)).isEqualByComparingTo("51.00");
    }

    @Test
    void searchWildcardsMatchLiterally() {
        deposit("1.00", "groceries");

        MvcTestResult result = getAs(fx.alice, "/api/transactions/search?q={q}", "%");

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$.length()").isEqualTo(0);
    }
}
