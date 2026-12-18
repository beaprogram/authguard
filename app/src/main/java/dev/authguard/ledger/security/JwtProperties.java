package dev.authguard.ledger.security;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.io.Resource;
import org.springframework.validation.annotation.Validated;

/**
 * JWT settings.
 *
 * @param issuer            expected {@code iss} claim
 * @param audience          this API's identifier; tokens must list it in {@code aud}
 * @param ttl               lifetime of tokens minted by the dev issuer
 * @param clockSkew         tolerance for {@code exp}/{@code nbf} checks
 * @param publicKeyLocation PEM RSA public key used to verify tokens outside dev/test profiles
 */
@Validated
@ConfigurationProperties("authguard.jwt")
public record JwtProperties(
        @NotBlank String issuer,
        @NotBlank String audience,
        @NotNull Duration ttl,
        @NotNull Duration clockSkew,
        Resource publicKeyLocation) {
}
