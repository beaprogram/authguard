package dev.authguard.rules;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Everything the AuthGuard rules need to know about one application. The rules themselves are
 * generic; only this object names the application's own classes. Framework types are referenced
 * by name so the rule library depends on nothing but ArchUnit.
 */
public final class AuthGuardConfig {

    /** Annotations that count as an explicit authorization decision on an endpoint. */
    public static final Set<String> DEFAULT_AUTHORIZATION_ANNOTATIONS = Set.of(
            "org.springframework.security.access.prepost.PreAuthorize",
            "org.springframework.security.access.prepost.PostAuthorize",
            "org.springframework.security.access.annotation.Secured",
            "jakarta.annotation.security.RolesAllowed",
            "jakarta.annotation.security.PermitAll",
            "jakarta.annotation.security.DenyAll");

    /** Types that decode or validate tokens. Only the configured JWT class may use them. */
    public static final Set<String> DEFAULT_JWT_DECODING_TYPES = Set.of(
            "org.springframework.security.oauth2.jwt.NimbusJwtDecoder",
            "org.springframework.security.oauth2.jwt.JwtDecoders",
            "org.springframework.security.oauth2.jwt.JwtValidators",
            "org.springframework.security.oauth2.jwt.JwtTimestampValidator",
            "org.springframework.security.oauth2.jwt.JwtIssuerValidator",
            "org.springframework.security.oauth2.jwt.JwtClaimValidator",
            "org.springframework.security.oauth2.core.OAuth2TokenValidator",
            "org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator",
            "com.nimbusds.jwt.SignedJWT",
            "com.nimbusds.jwt.JWTParser",
            "com.nimbusds.jose.JWSVerifier",
            "com.nimbusds.jose.crypto.MACVerifier",
            "com.nimbusds.jose.crypto.RSASSAVerifier",
            "com.nimbusds.jose.crypto.ECDSAVerifier");

    /** Calls that set up symmetric (shared secret) token verification, as "owner#method". */
    public static final Set<String> DEFAULT_SYMMETRIC_JWT_CALLS = Set.of(
            "org.springframework.security.oauth2.jwt.NimbusJwtDecoder#withSecretKey",
            "com.nimbusds.jose.crypto.MACVerifier#<init>");

    /** Persistence types a controller must never use directly. */
    public static final Set<String> DEFAULT_PERSISTENCE_TYPES = Set.of(
            "org.springframework.data.repository.Repository",
            "jakarta.persistence.EntityManager",
            "org.springframework.jdbc.core.JdbcTemplate",
            "org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate",
            "org.springframework.jdbc.core.simple.JdbcClient");

    /** Repository methods that write an entity the caller already holds; they are not lookups. */
    public static final Set<String> DEFAULT_REPOSITORY_WRITE_METHODS = Set.of(
            "save", "saveAll", "saveAndFlush", "saveAllAndFlush", "flush");

    private final String basePackage;
    private final Set<String> authorizationAnnotations;
    private final Set<String> endpointAllowlist;
    private final String jwtConfigClass;
    private final Set<String> jwtDecodingTypes;
    private final Set<String> symmetricJwtCalls;
    private final Set<String> persistenceTypes;
    private final String ownershipGuardClass;
    private final Set<String> ownedRepositories;
    private final String ownershipExemptAnnotation;
    private final Map<String, String> ownershipExemptionAllowlist;
    private final Pattern ownerScopedMethod;
    private final Set<String> repositoryWriteMethods;
    private final Pattern adminExpression;
    private final Set<String> privilegedFieldTypes;
    private final Pattern privilegedFieldName;

    private AuthGuardConfig(Builder b) {
        this.basePackage = Objects.requireNonNull(b.basePackage, "basePackage");
        this.authorizationAnnotations = Set.copyOf(b.authorizationAnnotations);
        this.endpointAllowlist = Set.copyOf(b.endpointAllowlist);
        this.jwtConfigClass = Objects.requireNonNull(b.jwtConfigClass, "jwtConfigClass");
        this.jwtDecodingTypes = Set.copyOf(b.jwtDecodingTypes);
        this.symmetricJwtCalls = Set.copyOf(b.symmetricJwtCalls);
        this.persistenceTypes = Set.copyOf(b.persistenceTypes);
        this.ownershipGuardClass = Objects.requireNonNull(b.ownershipGuardClass, "ownershipGuardClass");
        this.ownedRepositories = Set.copyOf(b.ownedRepositories);
        this.ownershipExemptAnnotation = Objects.requireNonNull(b.ownershipExemptAnnotation, "ownershipExemptAnnotation");
        this.ownershipExemptionAllowlist = Map.copyOf(b.ownershipExemptionAllowlist);
        this.ownerScopedMethod = b.ownerScopedMethod;
        this.repositoryWriteMethods = Set.copyOf(b.repositoryWriteMethods);
        this.adminExpression = b.adminExpression;
        this.privilegedFieldTypes = Set.copyOf(b.privilegedFieldTypes);
        this.privilegedFieldName = b.privilegedFieldName;
    }

    public static Builder forBasePackage(String basePackage) {
        return new Builder(basePackage);
    }

    public String basePackage() { return basePackage; }
    public Set<String> authorizationAnnotations() { return authorizationAnnotations; }
    public Set<String> endpointAllowlist() { return endpointAllowlist; }
    public String jwtConfigClass() { return jwtConfigClass; }
    public Set<String> jwtDecodingTypes() { return jwtDecodingTypes; }
    public Set<String> symmetricJwtCalls() { return symmetricJwtCalls; }
    public Set<String> persistenceTypes() { return persistenceTypes; }
    public String ownershipGuardClass() { return ownershipGuardClass; }
    public Set<String> ownedRepositories() { return ownedRepositories; }
    public String ownershipExemptAnnotation() { return ownershipExemptAnnotation; }
    /** Reviewed exemptions: method full name to the exact reason (rule AG-ARCH-07). */
    public Map<String, String> ownershipExemptionAllowlist() { return ownershipExemptionAllowlist; }
    public Pattern ownerScopedMethod() { return ownerScopedMethod; }
    public Set<String> repositoryWriteMethods() { return repositoryWriteMethods; }
    public Pattern adminExpression() { return adminExpression; }
    public Set<String> privilegedFieldTypes() { return privilegedFieldTypes; }
    public Pattern privilegedFieldName() { return privilegedFieldName; }

    public static final class Builder {
        private final String basePackage;
        private final Set<String> authorizationAnnotations = new LinkedHashSet<>(DEFAULT_AUTHORIZATION_ANNOTATIONS);
        private final Set<String> endpointAllowlist = new LinkedHashSet<>();
        private String jwtConfigClass;
        private final Set<String> jwtDecodingTypes = new LinkedHashSet<>(DEFAULT_JWT_DECODING_TYPES);
        private final Set<String> symmetricJwtCalls = new LinkedHashSet<>(DEFAULT_SYMMETRIC_JWT_CALLS);
        private final Set<String> persistenceTypes = new LinkedHashSet<>(DEFAULT_PERSISTENCE_TYPES);
        private String ownershipGuardClass;
        private final Set<String> ownedRepositories = new LinkedHashSet<>();
        private String ownershipExemptAnnotation;
        private final Map<String, String> ownershipExemptionAllowlist = new LinkedHashMap<>();
        /** Repository methods scoped to the caller by name, for example findByOwner_Id or findAllOwnedBy. */
        private Pattern ownerScopedMethod = Pattern.compile(".*(Owner|Owned).*");
        private final Set<String> repositoryWriteMethods = new LinkedHashSet<>(DEFAULT_REPOSITORY_WRITE_METHODS);
        /** Authorization expressions that restrict a method to administrators. */
        private Pattern adminExpression = Pattern.compile(
                "\\s*(hasRole\\(\\s*'ADMIN'\\s*\\)|hasAuthority\\(\\s*'ROLE_ADMIN'\\s*\\)|ROLE_ADMIN|ADMIN)\\s*");
        private final Set<String> privilegedFieldTypes = new LinkedHashSet<>();
        private Pattern privilegedFieldName = Pattern.compile(
                "(?i)(role|roles|authorities|admin|isAdmin|permissions|ownerId|owner)");

        private Builder(String basePackage) {
            this.basePackage = basePackage;
        }

        /** An endpoint, as "fully.qualified.Class#method", that may skip the authorization annotation. */
        public Builder allowEndpointWithoutAuthorization(String classAndMethod) {
            endpointAllowlist.add(classAndMethod);
            return this;
        }

        public Builder jwtConfigClass(String className) {
            this.jwtConfigClass = className;
            return this;
        }

        public Builder ownershipGuard(String className) {
            this.ownershipGuardClass = className;
            return this;
        }

        public Builder ownedRepository(String className) {
            ownedRepositories.add(className);
            return this;
        }

        public Builder ownershipExemptAnnotation(String annotationName) {
            this.ownershipExemptAnnotation = annotationName;
            return this;
        }

        /** Reviewed exemptions, usually from {@link ExemptionAllowlist#load}. Empty means no exemption is allowed. */
        public Builder ownershipExemptionAllowlist(Map<String, String> entries) {
            ownershipExemptionAllowlist.putAll(entries);
            return this;
        }

        public Builder ownerScopedMethod(Pattern pattern) {
            this.ownerScopedMethod = pattern;
            return this;
        }

        public Builder adminExpression(Pattern pattern) {
            this.adminExpression = pattern;
            return this;
        }

        public Builder privilegedFieldType(String className) {
            privilegedFieldTypes.add(className);
            return this;
        }

        public Builder privilegedFieldName(Pattern pattern) {
            this.privilegedFieldName = pattern;
            return this;
        }

        public AuthGuardConfig build() {
            return new AuthGuardConfig(this);
        }
    }
}
