package dev.authguard.ledger.api;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.support.IntegrationTest;
import java.math.BigDecimal;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/** Object-level authorization (OWASP API1 / A01, CWE-639): users only reach their own accounts. */
class AccountAuthorizationIT extends IntegrationTest {

    @Test
    void ownerCanReadOwnAccount() {
        MvcTestResult result = getAs(fx.alice, "/api/accounts/{id}", fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$.name").isEqualTo("Alice Checking");
    }

    @Test
    void otherUserCannotReadForeignAccount() {
        MvcTestResult result = getAs(fx.bob, "/api/accounts/{id}", fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(body(result)).doesNotContain("Alice Checking");
    }

    @Test
    void foreignAndNonexistentAccountsAreIndistinguishable() {
        MvcTestResult foreign = getAs(fx.bob, "/api/accounts/{id}", fx.aliceAccount.getId());
        MvcTestResult missing = getAs(fx.bob, "/api/accounts/{id}", 999_999);

        assertThat(foreign).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(missing).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(body(foreign))
                .isEqualTo(body(missing).replace("999999", fx.aliceAccount.getId().toString()));
    }

    @Test
    void anonymousCannotReadAccounts() {
        assertThat(getAnonymous("/api/accounts/{id}", fx.aliceAccount.getId())).hasStatus(HttpStatus.UNAUTHORIZED);
        assertThat(getAnonymous("/api/accounts")).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    @Test
    void accountListContainsOnlyOwnAccounts() {
        MvcTestResult result = getAs(fx.bob, "/api/accounts");

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$[*].id").asArray().containsExactly(fx.bobAccount.getId().intValue());
    }

    @Test
    void ownerCanListOwnAccountTransactions() {
        postAs(fx.alice, "/api/accounts/{id}/transactions", """
                {"type": "DEPOSIT", "amount": 5.00, "description": "first"}
                """, fx.aliceAccount.getId());
        postAs(fx.alice, "/api/accounts/{id}/transactions", """
                {"type": "DEPOSIT", "amount": 6.00, "description": "elsewhere"}
                """, fx.aliceUsdAccount.getId());

        MvcTestResult result = getAs(fx.alice, "/api/accounts/{id}/transactions", fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$.items[*].description").asArray().containsExactly("first");
        assertThat(result).bodyJson().extractingPath("$.totalElements").isEqualTo(1);
    }

    @Test
    void otherUserCannotListForeignAccountTransactions() {
        MvcTestResult result = getAs(fx.bob, "/api/accounts/{id}/transactions", fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.NOT_FOUND);
    }

    @Test
    void otherUserCannotWithdrawFromForeignAccount() {
        MvcTestResult result = postAs(fx.bob, "/api/accounts/{id}/transactions",
                """
                {"type": "WITHDRAWAL", "amount": 10.00}
                """, fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(fx.balanceOf(fx.aliceAccount)).isEqualByComparingTo("100.00");
    }

    @Test
    void transactionFilterCannotReachForeignAccount() {
        postAs(fx.alice, "/api/accounts/{id}/transactions",
                """
                {"type": "DEPOSIT", "amount": 1.00, "description": "alice private memo"}
                """, fx.aliceAccount.getId());

        MvcTestResult result = getAs(fx.bob, "/api/transactions?accountId={id}", fx.aliceAccount.getId());

        assertThat(result).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(body(result)).doesNotContain("alice private memo");
    }

    @Test
    void transactionListContainsOnlyOwnTransactions() {
        postAs(fx.alice, "/api/accounts/{id}/transactions",
                """
                {"type": "DEPOSIT", "amount": 1.00, "description": "alice private memo"}
                """, fx.aliceAccount.getId());
        postAs(fx.bob, "/api/accounts/{id}/transactions",
                """
                {"type": "DEPOSIT", "amount": 2.00, "description": "bob memo"}
                """, fx.bobAccount.getId());

        MvcTestResult result = getAs(fx.bob, "/api/transactions");

        assertThat(result).hasStatus(HttpStatus.OK);
        assertThat(result).bodyJson().extractingPath("$.items[*].accountId").asArray()
                .containsOnly(fx.bobAccount.getId().intValue());
    }

    @Test
    void transferFromForeignAccountIsRejected() {
        MvcTestResult result = postAs(fx.bob, "/api/transfers",
                """
                {"fromAccountId": %d, "toAccountId": %d, "amount": 60.00}
                """.formatted(fx.aliceAccount.getId(), fx.bobAccount.getId()));

        assertThat(result).hasStatus(HttpStatus.NOT_FOUND);
        assertThat(fx.balanceOf(fx.aliceAccount)).isEqualByComparingTo("100.00");
        assertThat(fx.balanceOf(fx.bobAccount)).isEqualByComparingTo("50.00");
    }

    @Test
    void newAccountAlwaysBelongsToCallerEvenIfBodyNamesAnotherOwner() {
        MvcTestResult result = postAs(fx.alice, "/api/accounts",
                """
                {"name": "Sneaky", "currency": "EUR", "ownerId": %d, "owner": {"id": %d}, "balance": 1000000}
                """.formatted(fx.bob.getId(), fx.bob.getId()));

        assertThat(result).hasStatus(HttpStatus.CREATED);
        long newId = ((Number) com.jayway.jsonpath.JsonPath.read(body(result), "$.id"))
                .longValue();
        assertThat(fx.ownerOf(newId)).isEqualTo(fx.alice.getId());
        assertThat(result).bodyJson().extractingPath("$.balance").satisfies(
                balance -> assertThat(new BigDecimal(balance.toString())).isEqualByComparingTo("0"));
    }
}
