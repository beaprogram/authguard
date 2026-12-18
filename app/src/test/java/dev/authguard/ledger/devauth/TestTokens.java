package dev.authguard.ledger.devauth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import dev.authguard.ledger.domain.AppUser;
import dev.authguard.ledger.security.JwtConfig;
import dev.authguard.ledger.security.JwtProperties;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.function.UnaryOperator;

/**
 * Mints valid tokens (through the real dev issuer) and forged or malformed ones (by hand)
 * for authorization and JWT validation tests. Lives in the devauth package to reach the key.
 */
public class TestTokens {

    private final DevTokenService tokenService;
    private final DevJwtKeys keys;
    private final JwtProperties properties;

    public TestTokens(DevTokenService tokenService, DevJwtKeys keys, JwtProperties properties) {
        this.tokenService = tokenService;
        this.keys = keys;
        this.properties = properties;
    }

    /** A genuine token, exactly as POST /auth/login would return it. */
    public String validFor(AppUser user) {
        return tokenService.issue(user).accessToken();
    }

    /** Claims a valid token for {@code user} would have; tests modify them before signing. */
    public JWTClaimsSet.Builder claimsFor(AppUser user) {
        Instant now = Instant.now();
        return new JWTClaimsSet.Builder()
                .issuer(properties.issuer())
                .audience(List.of(properties.audience()))
                .subject(user.getUsername())
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofMinutes(5))))
                .jwtID(UUID.randomUUID().toString())
                .claim(JwtConfig.USER_ID_CLAIM, user.getId())
                .claim(JwtConfig.ROLES_CLAIM, List.of(user.getRole().name()));
    }

    /** Signed with the real key, but with modified claims. */
    public String signedWithRealKey(AppUser user, UnaryOperator<JWTClaimsSet.Builder> modify) {
        return rs256(modify.apply(claimsFor(user)).build(), keys.privateKey());
    }

    /** Perfectly formed, but signed by an attacker's own RSA key. */
    public String signedWithAttackerKey(AppUser user, UnaryOperator<JWTClaimsSet.Builder> modify) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            return rs256(modify.apply(claimsFor(user)).build(), generator.generateKeyPair().getPrivate());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** HS256 with a shared secret: what a hard-coded-secret configuration would accept. */
    public String hs256(AppUser user, byte[] secret, UnaryOperator<JWTClaimsSet.Builder> modify) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).type(JOSEObjectType.JWT).build(),
                    modify.apply(claimsFor(user)).build());
            jwt.sign(new MACSigner(secret));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Unsigned token with alg "none". */
    public String unsigned(AppUser user, UnaryOperator<JWTClaimsSet.Builder> modify) {
        return new PlainJWT(modify.apply(claimsFor(user)).build()).serialize();
    }

    /** The RSA public key bytes, which an algorithm-confusion attack uses as an HMAC secret. */
    public byte[] publicKeyBytes() {
        return keys.publicKey().getEncoded();
    }

    private static String rs256(JWTClaimsSet claims, PrivateKey key) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).type(JOSEObjectType.JWT).build(),
                    claims);
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }
}
