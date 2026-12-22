package dev.authguard.ledger.devauth;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import dev.authguard.ledger.domain.AppUser;
import dev.authguard.ledger.repository.UserRepository;
import dev.authguard.ledger.security.JwtConfig;
import dev.authguard.ledger.security.JwtProperties;
import dev.authguard.ledger.security.LoginRateLimiter;
import dev.authguard.ledger.service.OwnershipExempt;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * DEV/TEST ONLY token issuer. In production an identity provider issues tokens and this
 * class does not exist in the application context.
 */
@Service
@Profile({"dev", "test"})
public class DevTokenService {

    /**
     * Hash of a random value nobody knows. Unknown usernames are checked against it so a
     * login for a missing user costs the same bcrypt time as a wrong password (no timing oracle).
     */
    private final String dummyHash;

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final LoginRateLimiter rateLimiter;
    private final JwtProperties properties;
    private final JwtEncoder encoder;
    private final Clock clock;

    public DevTokenService(UserRepository users, PasswordEncoder passwordEncoder, LoginRateLimiter rateLimiter,
                           JwtProperties properties, DevJwtKeys keys, Clock clock) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.rateLimiter = rateLimiter;
        this.properties = properties;
        this.clock = clock;
        RSAKey jwk = new RSAKey.Builder(keys.publicKey()).privateKey(keys.privateKey()).build();
        this.encoder = new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(jwk)));
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    public record IssuedToken(String accessToken, long expiresInSeconds) {
    }

    @OwnershipExempt("authentication: looks up the user who is logging in, by username")
    @Transactional(readOnly = true)
    public IssuedToken login(String username, String password, String clientAddress) {
        rateLimiter.checkAllowed(username, clientAddress);
        Optional<AppUser> user = users.findByUsername(username);
        String hash = user.map(AppUser::getPasswordHash).orElse(dummyHash);
        boolean matches = passwordEncoder.matches(password, hash);
        if (user.isEmpty() || !matches) {
            rateLimiter.recordFailure(username, clientAddress);
            throw new InvalidCredentialsException();
        }
        rateLimiter.recordSuccess(username);
        return issue(user.get());
    }

    IssuedToken issue(AppUser user) {
        Instant now = clock.instant();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())
                .audience(List.of(properties.audience()))
                .subject(user.getUsername())
                .issuedAt(now)
                .notBefore(now)
                .expiresAt(now.plus(properties.ttl()))
                .id(UUID.randomUUID().toString())
                .claim(JwtConfig.USER_ID_CLAIM, user.getId())
                .claim(JwtConfig.ROLES_CLAIM, List.of(user.getRole().name()))
                .build();
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).type("JWT").build();
        String token = encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return new IssuedToken(token, properties.ttl().toSeconds());
    }
}
