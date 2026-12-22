import java.nio.charset.StandardCharsets;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

class TokenConfig {

    private static final String SIGNING_SECRET = "an-internal-signing-key-for-batch-jobs";

    private final String configuredSecret;

    TokenConfig(String configuredSecret) {
        this.configuredSecret = configuredSecret;
    }

    JwtDecoder fromConstant() {
        return NimbusJwtDecoder.withSecretKey(
                // ruleid: authguard.hardcoded-jwt-secret
                new SecretKeySpec(SIGNING_SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"))
                .macAlgorithm(MacAlgorithm.HS256)
                .build();
    }

    JwtDecoder fromLiteral() {
        return NimbusJwtDecoder.withSecretKey(
                // ruleid: authguard.hardcoded-jwt-secret
                new SecretKeySpec("inline-secret-value-0123456789abcdef".getBytes(), "HmacSHA256"))
                .build();
    }

    Object otherLibraries() throws Exception {
        // ruleid: authguard.hardcoded-jwt-secret
        Object nimbusSigner = new MACSigner("nimbus-signing-secret-0123456789abcdef");
        // ruleid: authguard.hardcoded-jwt-secret
        Object nimbusVerifier = new MACVerifier(SIGNING_SECRET);
        // ruleid: authguard.hardcoded-jwt-secret
        Object jjwtKey = Keys.hmacShaKeyFor("jjwt-signing-secret-0123456789abcdef".getBytes(StandardCharsets.UTF_8));
        // ruleid: authguard.hardcoded-jwt-secret
        Object auth0 = Algorithm.HMAC256("auth0-signing-secret");
        // ok: authguard.hardcoded-jwt-secret
        Object configured = new MACVerifier(configuredSecret);
        return new Object[] {nimbusSigner, nimbusVerifier, jjwtKey, auth0, configured};
    }

    JwtDecoder fromConfiguration() {
        return NimbusJwtDecoder.withSecretKey(
                // ok: authguard.hardcoded-jwt-secret
                new SecretKeySpec(configuredSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"))
                .build();
    }
}
