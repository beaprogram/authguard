package dev.authguard.ledger.security;

import static org.assertj.core.api.Assertions.assertThat;

import dev.authguard.ledger.support.TestcontainersConfig;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.assertj.MvcTestResult;
import org.springframework.test.web.servlet.assertj.MockMvcTester;

/**
 * With no dev/test profile (as in production) the dev token issuer must not exist, and tokens
 * are verified only against the configured public key.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfig.class)
class ProdProfileIT {

    @DynamicPropertySource
    static void publicKey(DynamicPropertyRegistry registry) {
        registry.add("authguard.jwt.public-key-location", () -> "file:" + writePublicKeyPem());
    }

    @Autowired
    private ApplicationContext context;

    @Autowired
    private MockMvcTester mvc;

    @Test
    void devTokenIssuerIsNotInTheContext() {
        assertThat(context.getBeanNamesForType(dev.authguard.ledger.devauth.DevTokenService.class)).isEmpty();
        assertThat(context.getBeanNamesForType(dev.authguard.ledger.devauth.DevJwtKeys.class)).isEmpty();
        assertThat(context.getBean(JwtVerificationKey.class)).isInstanceOf(PemJwtVerificationKey.class);
    }

    @Test
    void loginEndpointDoesNotExist() {
        MvcTestResult result = mvc.post().uri("/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"username": "admin", "password": "admin-dev-password"}
                        """)
                .exchange();

        assertThat(result).hasStatus(HttpStatus.NOT_FOUND);
    }

    @Test
    void apiStillRequiresAuthentication() {
        assertThat(mvc.get().uri("/api/me").exchange()).hasStatus(HttpStatus.UNAUTHORIZED);
    }

    private static Path writePublicKeyPem() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            byte[] der = generator.generateKeyPair().getPublic().getEncoded();
            String pem = "-----BEGIN PUBLIC KEY-----\n"
                    + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(der)
                    + "\n-----END PUBLIC KEY-----\n";
            Path file = Files.createTempFile("ledger-api-test-public", ".pem");
            file.toFile().deleteOnExit();
            return Files.writeString(file, pem);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
