package dev.authguard.ledger.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

class LoginRateLimiterTest {

    /** A clock the test moves by hand. */
    static final class MutableClock extends Clock {
        private Instant now = Instant.parse("2026-01-01T00:00:00Z");

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private final MutableClock clock = new MutableClock();
    private final LoginRateLimiter limiter = new LoginRateLimiter(5, 20, Duration.ofMinutes(1), clock);

    private void fail(String user, String client, int times) {
        for (int i = 0; i < times; i++) {
            limiter.recordFailure(user, client);
        }
    }

    @Test
    void allowsUpToTheLimit() {
        fail("alice", "1.1.1.1", 4);

        assertThatCode(() -> limiter.checkAllowed("alice", "1.1.1.1")).doesNotThrowAnyException();
    }

    @Test
    void blocksAtTheUsernameLimitFromAnyClient() {
        fail("alice", "1.1.1.1", 5);

        assertThatThrownBy(() -> limiter.checkAllowed("alice", "2.2.2.2"))
                .isInstanceOf(TooManyLoginAttemptsException.class);
    }

    @Test
    void usernameMatchingIsCaseInsensitive() {
        fail("Alice", "1.1.1.1", 5);

        assertThatThrownBy(() -> limiter.checkAllowed("ALICE", "1.1.1.1"))
                .isInstanceOf(TooManyLoginAttemptsException.class);
    }

    @Test
    void blocksAClientSprayingManyUsernames() {
        for (int i = 0; i < 20; i++) {
            limiter.recordFailure("user" + i, "6.6.6.6");
        }

        assertThatThrownBy(() -> limiter.checkAllowed("fresh-user", "6.6.6.6"))
                .isInstanceOf(TooManyLoginAttemptsException.class);
        assertThatCode(() -> limiter.checkAllowed("fresh-user", "7.7.7.7")).doesNotThrowAnyException();
    }

    @Test
    void unblocksWhenTheWindowPasses() {
        fail("alice", "1.1.1.1", 5);
        clock.advance(Duration.ofSeconds(61));

        assertThatCode(() -> limiter.checkAllowed("alice", "1.1.1.1")).doesNotThrowAnyException();
    }

    @Test
    void retryAfterReflectsTheOldestFailure() {
        fail("alice", "1.1.1.1", 5);
        clock.advance(Duration.ofSeconds(20));

        assertThatThrownBy(() -> limiter.checkAllowed("alice", "1.1.1.1"))
                .isInstanceOfSatisfying(TooManyLoginAttemptsException.class,
                        e -> assertThat(e.retryAfterSeconds()).isEqualTo(40));
    }

    @Test
    void successClearsTheUsernameCounter() {
        fail("alice", "1.1.1.1", 4);
        limiter.recordSuccess("alice");
        fail("alice", "1.1.1.1", 4);

        assertThatCode(() -> limiter.checkAllowed("alice", "1.1.1.1")).doesNotThrowAnyException();
    }
}
