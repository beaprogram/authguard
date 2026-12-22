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

    JwtDecoder fromConfiguration() {
        return NimbusJwtDecoder.withSecretKey(
                // ok: authguard.hardcoded-jwt-secret
                new SecretKeySpec(configuredSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"))
                .build();
    }
}
