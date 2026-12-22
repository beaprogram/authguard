package dev.authguard.rules;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.methods;
import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.base.DescribedPredicate;
import com.tngtech.archunit.core.domain.JavaAnnotation;
import com.tngtech.archunit.core.domain.JavaCall;
import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.domain.JavaCodeUnit;
import com.tngtech.archunit.core.domain.JavaCodeUnitAccess;
import com.tngtech.archunit.core.domain.JavaField;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.domain.JavaModifier;
import com.tngtech.archunit.core.domain.JavaParameter;
import com.tngtech.archunit.core.domain.properties.CanBeAnnotated;
import com.tngtech.archunit.core.domain.properties.HasAnnotations;
import com.tngtech.archunit.lang.ArchCondition;
import com.tngtech.archunit.lang.ArchRule;
import com.tngtech.archunit.lang.ConditionEvents;
import com.tngtech.archunit.lang.CompositeArchRule;
import com.tngtech.archunit.lang.SimpleConditionEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * AuthGuard's architecture rules for broken access control. Every rule id is stable and is
 * the first token of the rule description, so reports and the benchmark can refer to it.
 *
 * <p>Violation messages follow one format: {@code <member>: <what is wrong> (File.java:line)}.
 */
public final class AuthGuardRules {

    public static final String ENDPOINT_AUTHORIZATION = "AG-ARCH-01";
    public static final String NO_PERSISTENCE_IN_CONTROLLERS = "AG-ARCH-02";
    public static final String JWT_IN_ONE_CLASS = "AG-ARCH-03";
    public static final String JWT_ASYMMETRIC_ONLY = "AG-ARCH-04";
    public static final String OWNED_DATA_THROUGH_GUARD = "AG-ARCH-05";
    public static final String PRIVILEGED_FIELDS_ADMIN_ONLY = "AG-ARCH-06";
    public static final String EXEMPTIONS_ALLOWLISTED = "AG-ARCH-07";

    static final String CONTROLLER = "org.springframework.stereotype.Controller";
    static final String REQUEST_MAPPING = "org.springframework.web.bind.annotation.RequestMapping";
    static final String REPOSITORY_STEREOTYPE = "org.springframework.stereotype.Repository";
    static final String JWT_DECODER = "org.springframework.security.oauth2.jwt.JwtDecoder";
    static final Set<String> BODY_BINDING_ANNOTATIONS = Set.of(
            "org.springframework.web.bind.annotation.RequestBody",
            "org.springframework.web.bind.annotation.ModelAttribute");
    static final Set<String> ROLE_ANNOTATIONS = Set.of(
            "org.springframework.security.access.prepost.PreAuthorize",
            "org.springframework.security.access.annotation.Secured",
            "jakarta.annotation.security.RolesAllowed");

    private AuthGuardRules() {
    }

    /** All rules, keyed by rule id, in id order. */
    public static Map<String, ArchRule> all(AuthGuardConfig config) {
        Map<String, ArchRule> rules = new LinkedHashMap<>();
        rules.put(ENDPOINT_AUTHORIZATION, endpointsDeclareAuthorization(config));
        rules.put(NO_PERSISTENCE_IN_CONTROLLERS, controllersDoNotUsePersistence(config));
        rules.put(JWT_IN_ONE_CLASS, jwtDecodingInOneClass(config));
        rules.put(JWT_ASYMMETRIC_ONLY, jwtVerificationIsAsymmetric(config));
        rules.put(OWNED_DATA_THROUGH_GUARD, ownedDataGoesThroughGuard(config));
        rules.put(PRIVILEGED_FIELDS_ADMIN_ONLY, privilegedFieldsOnlyInAdminEndpoints(config));
        rules.put(EXEMPTIONS_ALLOWLISTED, ownershipExemptionsAreAllowlisted(config));
        return rules;
    }

    /**
     * Names every configured class that is missing from the import. A misspelt name would
     * otherwise make some rules pass without checking anything.
     */
    public static List<String> missingConfiguredClasses(AuthGuardConfig config, JavaClasses classes) {
        Set<String> names = new LinkedHashSet<>();
        names.add(config.jwtConfigClass());
        names.add(config.ownershipGuardClass());
        names.addAll(config.ownedRepositories());
        names.addAll(config.privilegedFieldTypes());
        List<String> missing = new ArrayList<>(names.stream().filter(n -> !classes.contain(n)).toList());
        if (!classes.contain(config.ownershipExemptAnnotation())) {
            missing.add(config.ownershipExemptAnnotation());
        }
        return missing;
    }

    // ------------------------------------------------------------------ AG-ARCH-01

    /** Every endpoint method carries an authorization annotation (or its class does), unless allowlisted. */
    public static ArchRule endpointsDeclareAuthorization(AuthGuardConfig config) {
        return methods()
                .that().areDeclaredInClassesThat().areMetaAnnotatedWith(CONTROLLER)
                .and().areMetaAnnotatedWith(REQUEST_MAPPING)
                .should(new ArchCondition<JavaMethod>("declare an authorization annotation") {
                    @Override
                    public void check(JavaMethod method, ConditionEvents events) {
                        boolean declared = hasAny(method, config.authorizationAnnotations())
                                || hasAny(method.getOwner(), config.authorizationAnnotations());
                        boolean allowlisted = config.endpointAllowlist()
                                .contains(method.getOwner().getName() + "#" + method.getName());
                        if (!declared && !allowlisted) {
                            events.add(SimpleConditionEvent.violated(method, format(method.getFullName(),
                                    "endpoint has no authorization annotation (@PreAuthorize, @PermitAll, ...)",
                                    method.getSourceCodeLocation().toString())));
                        }
                    }
                })
                .as(ENDPOINT_AUTHORIZATION + " every endpoint declares who may call it")
                .because("an endpoint without an explicit decision falls back to whatever the URL rules happen to allow (CWE-862)");
    }

    // ------------------------------------------------------------------ AG-ARCH-02

    /** Controllers reach data only through services, never through repositories or JDBC/JPA directly. */
    public static ArchRule controllersDoNotUsePersistence(AuthGuardConfig config) {
        DescribedPredicate<JavaClass> persistence = DescribedPredicate.describe(
                "repositories or other persistence APIs",
                type -> type.isMetaAnnotatedWith(REPOSITORY_STEREOTYPE)
                        || config.persistenceTypes().stream().anyMatch(type::isAssignableTo));
        return noClasses()
                .that().areMetaAnnotatedWith(CONTROLLER)
                .should().dependOnClassesThat(persistence)
                .as(NO_PERSISTENCE_IN_CONTROLLERS + " controllers never use repositories or persistence APIs directly")
                .because("ownership checks live in the service layer; a controller that queries data itself skips them (CWE-639)");
    }

    // ------------------------------------------------------------------ AG-ARCH-03

    /** Token decoding and validation happen in exactly one configured class, which defines the JwtDecoder. */
    public static ArchRule jwtDecodingInOneClass(AuthGuardConfig config) {
        DescribedPredicate<JavaClass> decodingTypes = DescribedPredicate.describe(
                "JWT decoding or validation types",
                type -> type.getName().equals(JWT_DECODER) || config.jwtDecodingTypes().contains(type.getName()));
        ArchRule onlyThere = noClasses()
                .that().doNotHaveFullyQualifiedName(config.jwtConfigClass())
                .and().resideInAPackage(config.basePackage() + "..")
                .should().dependOnClassesThat(decodingTypes);
        ArchRule definedThere = classes()
                .that().haveFullyQualifiedName(config.jwtConfigClass())
                .should(new ArchCondition<JavaClass>("define the JwtDecoder") {
                    @Override
                    public void check(JavaClass type, ConditionEvents events) {
                        boolean defines = type.getMethods().stream()
                                .anyMatch(m -> m.getRawReturnType().isAssignableTo(JWT_DECODER));
                        if (!defines) {
                            events.add(SimpleConditionEvent.violated(type, format(type.getName(),
                                    "configured JWT class does not define a method returning JwtDecoder",
                                    type.getSourceCodeLocation().toString())));
                        }
                    }
                });
        return CompositeArchRule.of(onlyThere).and(definedThere)
                .as(JWT_IN_ONE_CLASS + " JWT decoding and validation live in " + simpleName(config.jwtConfigClass()) + " only")
                .because("a second, quietly weaker token check is how signature, issuer or audience checks get bypassed (CWE-287)");
    }

    // ------------------------------------------------------------------ AG-ARCH-04

    /** No code sets up shared-secret (HMAC) token verification. */
    public static ArchRule jwtVerificationIsAsymmetric(AuthGuardConfig config) {
        return classes()
                .that().resideInAPackage(config.basePackage() + "..")
                .should(new ArchCondition<JavaClass>("not set up shared-secret token verification") {
                    @Override
                    public void check(JavaClass type, ConditionEvents events) {
                        for (JavaCodeUnit unit : type.getCodeUnits()) {
                            for (JavaCall<?> call : unit.getCallsFromSelf()) {
                                String target = call.getTargetOwner().getName() + "#" + call.getName();
                                if (config.symmetricJwtCalls().contains(target)) {
                                    events.add(SimpleConditionEvent.violated(type, format(unit.getFullName(),
                                            "sets up shared-secret JWT verification via " + simpleName(call.getTargetOwner().getName()) + "." + call.getName(),
                                            call.getSourceCodeLocation().toString())));
                                }
                            }
                        }
                    }
                })
                .as(JWT_ASYMMETRIC_ONLY + " tokens are verified with public keys only")
                .because("with a shared secret, anyone who holds or extracts the secret can mint tokens with any role (CWE-321, CWE-798)");
    }

    // ------------------------------------------------------------------ AG-ARCH-05

    /**
     * Any method that reads owned data through an owned repository (other than owner-scoped
     * queries and plain writes) must call the ownership guard, be admin-only, or carry the
     * exemption annotation with a reason.
     */
    public static ArchRule ownedDataGoesThroughGuard(AuthGuardConfig config) {
        DescribedPredicate<JavaClass> checkedClasses = DescribedPredicate.describe(
                "application classes other than the ownership guard and the persistence layer",
                type -> !type.getName().equals(config.ownershipGuardClass())
                        && config.persistenceTypes().stream().noneMatch(type::isAssignableTo)
                        && !type.isMetaAnnotatedWith(REPOSITORY_STEREOTYPE));
        return methods()
                .that().areDeclaredInClassesThat().resideInAPackage(config.basePackage() + "..")
                .and().areDeclaredInClassesThat(checkedClasses)
                .and(DescribedPredicate.describe("are not lambda bodies", (JavaMethod m) -> !isLambdaBody(m)))
                .should(new ArchCondition<JavaMethod>("load owned data only through the ownership guard") {
                    @Override
                    public void check(JavaMethod method, ConditionEvents events) {
                        List<JavaCodeUnitAccess<?>> calls = accessesIncludingLambdas(method);
                        List<JavaCodeUnitAccess<?>> ownedReads = calls.stream()
                                .filter(call -> isOwnedRead(call, config))
                                .toList();
                        if (ownedReads.isEmpty()) {
                            return;
                        }
                        boolean guarded = calls.stream()
                                .anyMatch(call -> call.getTargetOwner().getName().equals(config.ownershipGuardClass()));
                        boolean adminOnly = isAdminOnly(method, config) || isAdminOnly(method.getOwner(), config);
                        Optional<String> exemption = annotationValue(method, config.ownershipExemptAnnotation());
                        if (exemption.isPresent() && exemption.get().isBlank()) {
                            events.add(SimpleConditionEvent.violated(method, format(method.getFullName(),
                                    "ownership exemption without a reason",
                                    method.getSourceCodeLocation().toString())));
                            return;
                        }
                        if (guarded || adminOnly || exemption.isPresent()) {
                            return;
                        }
                        for (JavaCodeUnitAccess<?> read : ownedReads) {
                            events.add(SimpleConditionEvent.violated(method, format(method.getFullName(),
                                    "reads owned data via " + simpleName(read.getTargetOwner().getName()) + "." + read.getName()
                                            + " without " + simpleName(config.ownershipGuardClass())
                                            + ", admin-only authorization or @" + simpleName(config.ownershipExemptAnnotation()),
                                    read.getSourceCodeLocation().toString())));
                        }
                    }
                })
                .as(OWNED_DATA_THROUGH_GUARD + " owned data is loaded through " + simpleName(config.ownershipGuardClass()))
                .because("a lookup by a request-supplied id without an ownership check is an IDOR (CWE-639)");
    }

    // ------------------------------------------------------------------ AG-ARCH-06

    /** Request bodies with privileged fields (role, owner, ...) are bound only by admin-only endpoints. */
    public static ArchRule privilegedFieldsOnlyInAdminEndpoints(AuthGuardConfig config) {
        return methods()
                .that().areDeclaredInClassesThat().areMetaAnnotatedWith(CONTROLLER)
                .and().areMetaAnnotatedWith(REQUEST_MAPPING)
                .should(new ArchCondition<JavaMethod>("bind privileged fields only when admin-only") {
                    @Override
                    public void check(JavaMethod method, ConditionEvents events) {
                        if (isAdminOnly(method, config) || isAdminOnly(method.getOwner(), config)) {
                            return;
                        }
                        for (JavaParameter parameter : method.getParameters()) {
                            if (BODY_BINDING_ANNOTATIONS.stream().noneMatch(parameter::isMetaAnnotatedWith)) {
                                continue;
                            }
                            JavaClass body = parameter.getRawType();
                            for (JavaField field : body.getAllFields()) {
                                if (field.getModifiers().contains(JavaModifier.STATIC) || !isPrivileged(field, config)) {
                                    continue;
                                }
                                events.add(SimpleConditionEvent.violated(method, format(method.getFullName(),
                                        "binds privileged field " + body.getSimpleName() + "." + field.getName()
                                                + " from the request but is not admin-only",
                                        method.getSourceCodeLocation().toString())));
                            }
                        }
                    }
                })
                .as(PRIVILEGED_FIELDS_ADMIN_ONLY + " privileged fields are bound from requests only by admin-only endpoints")
                .because("binding a role or owner field from a user's request lets the user set it (mass assignment, CWE-915)");
    }

    // ------------------------------------------------------------------ AG-ARCH-07

    /**
     * Every method with the exemption annotation is on the reviewed allowlist, with the same
     * reason. A new exemption fails the build until the allowlist is changed on purpose.
     */
    public static ArchRule ownershipExemptionsAreAllowlisted(AuthGuardConfig config) {
        return methods()
                .that().areDeclaredInClassesThat().resideInAPackage(config.basePackage() + "..")
                .and().areAnnotatedWith(config.ownershipExemptAnnotation())
                .should(new ArchCondition<JavaMethod>("be on the reviewed exemption allowlist") {
                    @Override
                    public void check(JavaMethod method, ConditionEvents events) {
                        String reviewed = config.ownershipExemptionAllowlist().get(method.getFullName());
                        String reason = annotationValue(method, config.ownershipExemptAnnotation()).orElse("");
                        if (reviewed == null) {
                            events.add(SimpleConditionEvent.violated(method, format(method.getFullName(),
                                    "@" + simpleName(config.ownershipExemptAnnotation()) + " is not on the reviewed exemption allowlist",
                                    method.getSourceCodeLocation().toString())));
                        } else if (!reviewed.equals(reason)) {
                            events.add(SimpleConditionEvent.violated(method, format(method.getFullName(),
                                    "exemption reason differs from the reviewed allowlist entry",
                                    method.getSourceCodeLocation().toString())));
                        }
                    }
                })
                .allowEmptyShould(true)
                .as(EXEMPTIONS_ALLOWLISTED + " every ownership exemption is on the reviewed allowlist")
                .because("an exemption is a hole in the ownership check; adding one must be a deliberate, reviewed change (CWE-639, CWE-863)");
    }

    /** Allowlist entries whose method no longer exists or no longer carries the exemption. */
    public static List<String> staleExemptionAllowlistEntries(AuthGuardConfig config, JavaClasses classes) {
        Set<String> exempted = new LinkedHashSet<>();
        for (JavaClass type : classes) {
            for (JavaMethod method : type.getMethods()) {
                if (method.isAnnotatedWith(config.ownershipExemptAnnotation())) {
                    exempted.add(method.getFullName());
                }
            }
        }
        return config.ownershipExemptionAllowlist().keySet().stream().filter(m -> !exempted.contains(m)).sorted().toList();
    }

    // ------------------------------------------------------------------ helpers

    static String format(String member, String problem, String location) {
        return member + ": " + problem + " " + location;
    }

    private static boolean hasAny(CanBeAnnotated element, Set<String> annotations) {
        return annotations.stream().anyMatch(element::isMetaAnnotatedWith);
    }

    private static boolean isOwnedRead(JavaCodeUnitAccess<?> call, AuthGuardConfig config) {
        JavaClass owner = call.getTargetOwner();
        boolean ownedRepository = config.ownedRepositories().stream().anyMatch(owner::isAssignableTo);
        return ownedRepository
                && !config.repositoryWriteMethods().contains(call.getName())
                && !config.ownerScopedMethod().matcher(call.getName()).matches();
    }

    /** True if every role annotation on the element restricts it to administrators. */
    static boolean isAdminOnly(HasAnnotations<?> element, AuthGuardConfig config) {
        boolean any = false;
        for (String annotation : ROLE_ANNOTATIONS) {
            if (!element.isAnnotatedWith(annotation)) {
                continue;
            }
            List<String> values = annotationValues(element.getAnnotationOfType(annotation));
            if (values.isEmpty() || !values.stream().allMatch(v -> config.adminExpression().matcher(v).matches())) {
                return false;
            }
            any = true;
        }
        return any;
    }

    private static Optional<String> annotationValue(JavaMethod method, String annotation) {
        if (!method.isAnnotatedWith(annotation)) {
            return Optional.empty();
        }
        return Optional.of(String.join(",", annotationValues(method.getAnnotationOfType(annotation))));
    }

    private static List<String> annotationValues(JavaAnnotation<?> annotation) {
        Object value = annotation.get("value").orElse(null);
        if (value == null) {
            return List.of();
        }
        if (value instanceof Object[] array) {
            return Stream.of(array).map(String::valueOf).toList();
        }
        return List.of(String.valueOf(value));
    }

    private static boolean isPrivileged(JavaField field, AuthGuardConfig config) {
        return config.privilegedFieldTypes().contains(field.getRawType().getName())
                || config.privilegedFieldName().matcher(field.getName()).matches();
    }

    /** javac compiles a lambda body in method m into a synthetic method named lambda$m$N. */
    private static boolean isLambdaBody(JavaMethod method) {
        return method.getName().startsWith("lambda$");
    }

    /** Method calls and method references (items::findById) of a method and of its lambda bodies. */
    private static List<JavaCodeUnitAccess<?>> accessesIncludingLambdas(JavaMethod method) {
        String prefix = "lambda$" + method.getName() + "$";
        List<JavaCodeUnitAccess<?>> accesses = new ArrayList<>();
        Stream.concat(Stream.of(method), method.getOwner().getMethods().stream()
                        .filter(m -> m.getName().startsWith(prefix)))
                .forEach(m -> {
                    accesses.addAll(m.getMethodCallsFromSelf());
                    accesses.addAll(m.getMethodReferencesFromSelf());
                });
        return accesses;
    }

    static String simpleName(String className) {
        return className.substring(className.lastIndexOf('.') + 1);
    }
}
