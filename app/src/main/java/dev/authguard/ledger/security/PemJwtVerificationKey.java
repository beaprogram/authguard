package dev.authguard.ledger.security;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import org.springframework.context.annotation.Profile;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Component;

/**
 * Outside the dev and test profiles, tokens are issued by a real identity provider and
 * verified with its public key. Startup fails if no key is configured: fail closed.
 */
@Component
@Profile("!dev & !test")
public class PemJwtVerificationKey implements JwtVerificationKey {

    private final RSAPublicKey publicKey;

    public PemJwtVerificationKey(JwtProperties properties) {
        Resource location = properties.publicKeyLocation();
        if (location == null || !location.exists()) {
            throw new IllegalStateException(
                    "authguard.jwt.public-key-location must point to a PEM RSA public key outside the dev/test profiles");
        }
        this.publicKey = readPem(location);
    }

    @Override
    public RSAPublicKey publicKey() {
        return publicKey;
    }

    static RSAPublicKey readPem(Resource resource) {
        try (InputStream in = resource.getInputStream()) {
            String pem = new String(in.readAllBytes(), StandardCharsets.US_ASCII);
            String base64 = pem.replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .replaceAll("\\s", "");
            byte[] der = Base64.getDecoder().decode(base64);
            return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
        } catch (IOException | GeneralSecurityException | IllegalArgumentException | ClassCastException e) {
            throw new IllegalStateException("Could not read RSA public key from " + resource, e);
        }
    }
}
