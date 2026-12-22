package dev.authguard.ledger.support;

import dev.authguard.ledger.domain.Account;
import dev.authguard.ledger.domain.AppUser;
import dev.authguard.ledger.domain.Role;
import dev.authguard.ledger.repository.AccountRepository;
import dev.authguard.ledger.repository.UserRepository;
import dev.authguard.ledger.security.AuthenticatedUser;
import java.math.BigDecimal;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Known starting state for every integration test:
 * alice (USER) owns aliceAccount (EUR 100.00) and aliceUsdAccount (USD 10.00),
 * bob (USER) owns bobAccount (EUR 50.00), admin (ADMIN) owns nothing.
 * Every user's email is {@link #emailOf(String) username@ledger.test}.
 */
public class Fixtures {

    public static final String ALICE_PASSWORD = "alice-test-password";
    public static final String BOB_PASSWORD = "bob-test-password";
    public static final String ADMIN_PASSWORD = "admin-test-password";

    /** bcrypt is slow on purpose; hash each test password once per JVM. */
    private static final Map<String, String> HASHES = new ConcurrentHashMap<>();

    private final JdbcTemplate jdbc;
    private final UserRepository users;
    private final AccountRepository accounts;
    private final PasswordEncoder passwordEncoder;

    public AppUser alice;
    public AppUser bob;
    public AppUser admin;
    public Account aliceAccount;
    public Account aliceUsdAccount;
    public Account bobAccount;

    public Fixtures(JdbcTemplate jdbc, UserRepository users, AccountRepository accounts,
                    PasswordEncoder passwordEncoder) {
        this.jdbc = jdbc;
        this.users = users;
        this.accounts = accounts;
        this.passwordEncoder = passwordEncoder;
    }

    public void reset() {
        jdbc.execute("truncate table ledger_transaction, account, app_user restart identity cascade");
        alice = user("alice", ALICE_PASSWORD, Role.USER);
        bob = user("bob", BOB_PASSWORD, Role.USER);
        admin = user("admin", ADMIN_PASSWORD, Role.ADMIN);
        aliceAccount = account(alice, "Alice Checking", "EUR", "100.00");
        aliceUsdAccount = account(alice, "Alice Dollars", "USD", "10.00");
        bobAccount = account(bob, "Bob Checking", "EUR", "50.00");
    }

    public AppUser user(String username, String password, Role role) {
        String hash = HASHES.computeIfAbsent(password, passwordEncoder::encode);
        return users.save(new AppUser(username, hash, username + " display", emailOf(username), role));
    }

    public static String emailOf(String username) {
        return username + "@ledger.test";
    }

    public Account account(AppUser owner, String name, String currency, String balance) {
        Account account = new Account(owner, name, currency);
        account.credit(new BigDecimal(balance));
        return accounts.save(account);
    }

    public BigDecimal balanceOf(Account account) {
        return jdbc.queryForObject("select balance from account where id = ?", BigDecimal.class, account.getId());
    }

    public Long ownerOf(long accountId) {
        return jdbc.queryForObject("select owner_id from account where id = ?", Long.class, accountId);
    }

    public String displayNameOf(AppUser user) {
        return jdbc.queryForObject("select display_name from app_user where id = ?", String.class, user.getId());
    }

    public String roleOf(AppUser user) {
        return jdbc.queryForObject("select role from app_user where id = ?", String.class, user.getId());
    }

    public static AuthenticatedUser principal(AppUser user) {
        return new AuthenticatedUser(user.getId(), user.getUsername(), user.getRole());
    }
}
