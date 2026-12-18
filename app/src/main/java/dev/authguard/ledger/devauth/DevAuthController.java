package dev.authguard.ledger.devauth;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.annotation.security.PermitAll;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * DEV/TEST ONLY login endpoint so local tooling and tests can obtain tokens for seeded users.
 * Absent in any other profile (see ProdProfileIT).
 */
@RestController
@Profile({"dev", "test"})
@RequestMapping("/auth")
public class DevAuthController {

    private final DevTokenService tokenService;

    public DevAuthController(DevTokenService tokenService) {
        this.tokenService = tokenService;
    }

    public record LoginRequest(
            @NotBlank @Size(max = 64) String username,
            @NotBlank @Size(max = 128) String password) {
    }

    public record TokenResponse(
            @JsonProperty("access_token") String accessToken,
            @JsonProperty("token_type") String tokenType,
            @JsonProperty("expires_in") long expiresIn) {
    }

    @PermitAll
    @PostMapping("/login")
    public TokenResponse login(@Valid @RequestBody LoginRequest request, HttpServletRequest http) {
        // getRemoteAddr, not X-Forwarded-For: a client-supplied header must not choose its own
        // rate-limit bucket. Behind a proxy, configure server.forward-headers-strategy instead.
        DevTokenService.IssuedToken token =
                tokenService.login(request.username(), request.password(), http.getRemoteAddr());
        return new TokenResponse(token.accessToken(), "Bearer", token.expiresInSeconds());
    }
}
