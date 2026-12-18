package dev.authguard.ledger.devauth;

import dev.authguard.ledger.security.JwtVerificationKey;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * DEV/TEST ONLY. A fresh RSA key pair generated in memory at startup. Nothing is written to
 * disk or committed, so there is no signing secret to leak; tokens stop working on restart.
 */
@Component
@Profile({"dev", "test"})
public class DevJwtKeys implements JwtVerificationKey {

    private final KeyPair keyPair;

    public DevJwtKeys() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(3072);
            this.keyPair = generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("RSA not available", e);
        }
    }

    @Override
    public RSAPublicKey publicKey() {
        return (RSAPublicKey) keyPair.getPublic();
    }

    RSAPrivateKey privateKey() {
        return (RSAPrivateKey) keyPair.getPrivate();
    }
}
