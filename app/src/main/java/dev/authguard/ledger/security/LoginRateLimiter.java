package dev.authguard.ledger.security;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Limits failed logins per username and per client address in a sliding window (CWE-307).
 * In-memory and per instance: good enough for one node, documented as a limit in the threat model.
 */
@Component
public class LoginRateLimiter {

    /** Above this many tracked keys, expired entries are purged to bound memory. */
    private static final int PURGE_THRESHOLD = 10_000;

    private final int maxFailuresPerUsername;
    private final int maxFailuresPerClient;
    private final Duration window;
    private final Clock clock;
    private final Map<String, Deque<Instant>> failures = new ConcurrentHashMap<>();

    @Autowired
    public LoginRateLimiter(
            @Value("${authguard.login.max-failures-per-username:5}") int maxFailuresPerUsername,
            @Value("${authguard.login.max-failures-per-client:20}") int maxFailuresPerClient,
            @Value("${authguard.login.window:PT1M}") Duration window,
            Clock clock) {
        this.maxFailuresPerUsername = maxFailuresPerUsername;
        this.maxFailuresPerClient = maxFailuresPerClient;
        this.window = window;
        this.clock = clock;
    }

    /**
     * Throws if either the username or the client address has too many recent failures.
     * Called before the password is checked, so a locked-out attacker gets no signal and
     * spends no server CPU on bcrypt.
     */
    public void checkAllowed(String username, String clientAddress) {
        Instant now = clock.instant();
        long retryAfter = Math.max(
                retryAfterSeconds(userKey(username), maxFailuresPerUsername, now),
                retryAfterSeconds(clientKey(clientAddress), maxFailuresPerClient, now));
        if (retryAfter > 0) {
            throw new TooManyLoginAttemptsException(retryAfter);
        }
    }

    public void recordFailure(String username, String clientAddress) {
        Instant now = clock.instant();
        if (failures.size() > PURGE_THRESHOLD) {
            purgeExpired(now);
        }
        append(userKey(username), now);
        append(clientKey(clientAddress), now);
    }

    public void recordSuccess(String username) {
        failures.remove(userKey(username));
    }

    private long retryAfterSeconds(String key, int limit, Instant now) {
        Deque<Instant> attempts = failures.get(key);
        if (attempts == null) {
            return 0;
        }
        synchronized (attempts) {
            dropExpired(attempts, now);
            if (attempts.size() < limit) {
                return 0;
            }
            Instant oldest = attempts.peekFirst();
            return Math.max(1, Duration.between(now, oldest.plus(window)).toSeconds());
        }
    }

    private void append(String key, Instant now) {
        Deque<Instant> attempts = failures.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (attempts) {
            dropExpired(attempts, now);
            attempts.addLast(now);
        }
    }

    private void dropExpired(Deque<Instant> attempts, Instant now) {
        Instant cutoff = now.minus(window);
        while (!attempts.isEmpty() && !attempts.peekFirst().isAfter(cutoff)) {
            attempts.pollFirst();
        }
    }

    private void purgeExpired(Instant now) {
        failures.entrySet().removeIf(entry -> {
            synchronized (entry.getValue()) {
                dropExpired(entry.getValue(), now);
                return entry.getValue().isEmpty();
            }
        });
    }

    private static String userKey(String username) {
        return "u:" + (username == null ? "" : username.toLowerCase(Locale.ROOT));
    }

    private static String clientKey(String clientAddress) {
        return "c:" + clientAddress;
    }
}
