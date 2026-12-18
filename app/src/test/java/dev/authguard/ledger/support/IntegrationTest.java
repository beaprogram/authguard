package dev.authguard.ledger.support;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;

import dev.authguard.ledger.devauth.DevJwtKeys;
import dev.authguard.ledger.devauth.DevTokenService;
import dev.authguard.ledger.devauth.TestTokens;
import dev.authguard.ledger.domain.AppUser;
import dev.authguard.ledger.repository.AccountRepository;
import dev.authguard.ledger.repository.UserRepository;
import dev.authguard.ledger.security.JwtProperties;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;

/**
 * Base for integration tests: full Spring context, real security filter chain, real JWT
 * validation, PostgreSQL in Testcontainers (pinned digest). One context is shared by all
 * subclasses; data is reset before each test.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(TestcontainersConfig.class)
public abstract class IntegrationTest {

    @Autowired
    protected MockMvcTester mvc;

    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private AccountRepository accountRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private DevTokenService devTokenService;
    @Autowired
    private DevJwtKeys devJwtKeys;
    @Autowired
    private JwtProperties jwtProperties;

    protected Fixtures fx;
    protected TestTokens tokens;

    @BeforeEach
    void resetData() {
        fx = new Fixtures(jdbc, userRepository, accountRepository, passwordEncoder);
        fx.reset();
        tokens = new TestTokens(devTokenService, devJwtKeys, jwtProperties);
    }

    protected static String bearer(String token) {
        return "Bearer " + token;
    }

    protected MvcTestResult getAs(AppUser user, String uri, Object... vars) {
        return mvc.get().uri(uri, vars).header(HttpHeaders.AUTHORIZATION, bearer(tokens.validFor(user))).exchange();
    }

    protected MvcTestResult getAnonymous(String uri, Object... vars) {
        return mvc.get().uri(uri, vars).exchange();
    }

    protected MvcTestResult getWithToken(String token, String uri, Object... vars) {
        return mvc.get().uri(uri, vars).header(HttpHeaders.AUTHORIZATION, bearer(token)).exchange();
    }

    protected MvcTestResult postAs(AppUser user, String uri, String json, Object... vars) {
        return mvc.post().uri(uri, vars).header(HttpHeaders.AUTHORIZATION, bearer(tokens.validFor(user)))
                .contentType(MediaType.APPLICATION_JSON).content(json).exchange();
    }

    protected MvcTestResult patchAs(AppUser user, String uri, String json, Object... vars) {
        return mvc.patch().uri(uri, vars).header(HttpHeaders.AUTHORIZATION, bearer(tokens.validFor(user)))
                .contentType(MediaType.APPLICATION_JSON).content(json).exchange();
    }

    protected static String body(MvcTestResult result) {
        try {
            return result.getResponse().getContentAsString(StandardCharsets.UTF_8);
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Error responses must never carry internals (CWE-209). */
    protected static void assertNoInternalsLeaked(MvcTestResult result) {
        assertThat(body(result))
                .doesNotContain("Exception")
                .doesNotContain("at dev.authguard")
                .doesNotContain("at org.springframework")
                .doesNotContain("java.")
                .doesNotContain("trace")
                .doesNotContainIgnoringCase("SQL")
                .doesNotContainIgnoringCase("hibernate");
    }
}
