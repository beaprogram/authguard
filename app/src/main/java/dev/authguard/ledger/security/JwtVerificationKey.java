package dev.authguard.ledger.security;

import java.security.interfaces.RSAPublicKey;

/** Source of the RSA public key that verifies access tokens. */
public interface JwtVerificationKey {

    RSAPublicKey publicKey();
}
