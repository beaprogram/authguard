package dev.authguard.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.lang.ArchRule;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * Proves each rule fires on the {@code bad} fixture app and stays quiet on the {@code good} one.
 * The bad cases assert the exact set of offending members, so a rule that fires too widely
 * fails here as well as one that misses.
 */
class AuthGuardRulesTest {

    private static final String F = "dev.authguard.rules.fixtures";
    private static final JavaClasses GOOD = new ClassFileImporter().importPackages(F + ".common", F + ".good");
    private static final JavaClasses BAD = new ClassFileImporter().importPackages(F + ".common", F + ".bad");
    private static final Map<String, String> GOOD_ALLOWLIST = Map.of(
            F + ".good.GoodItemService.forNightlyJob(long)", "system job: reads an item by an id that never comes from a request");
    private static final Map<String, String> BAD_ALLOWLIST = Map.of(
            F + ".bad.BadItemService.blankReason(long)", "a reason that does not match the annotation");
    private static final AuthGuardConfig GOOD_CONFIG = config(F + ".good.GoodJwtConfig", GOOD_ALLOWLIST);
    private static final AuthGuardConfig BAD_CONFIG = config(F + ".bad.BadJwtConfig", BAD_ALLOWLIST);

    /** Member name at the start of a violation line, for example "pkg.Class.method". */
    private static final Pattern MEMBER = Pattern.compile("^([\\w.$<>]+?)(\\(|:)");
    private static final Pattern LOCATION = Pattern.compile("\\((\\w+\\.java):(\\d+)\\)$");

    private static AuthGuardConfig config(String jwtClass) {
        return config(jwtClass, Map.of());
    }

    private static AuthGuardConfig config(String jwtClass, Map<String, String> allowlist) {
        return AuthGuardConfig.forBasePackage(F)
                .jwtConfigClass(jwtClass)
                .ownershipExemptionAllowlist(allowlist)
                .ownershipGuard(F + ".common.ItemGuard")
                .ownedRepository(F + ".common.ItemRepository")
                .ownershipExemptAnnotation(F + ".common.Exempt")
                .privilegedFieldType(F + ".common.Role")
                .build();
    }

    private static List<String> violations(ArchRule rule, JavaClasses classes) {
        return rule.evaluate(classes).getFailureReport().getDetails();
    }

    /** Offending members of the bad app, with the fixtures package prefix removed. */
    private static Set<String> offenders(ArchRule rule) {
        return violations(rule, BAD).stream()
                .map(line -> {
                    Matcher m = MEMBER.matcher(line);
                    assertThat(m.find()).as("violation starts with a member name: %s", line).isTrue();
                    return m.group(1).replace(F + ".", "");
                })
                .collect(Collectors.toSet());
    }

    @Test
    void ag01_endpointsWithoutAuthorizationAreFlagged() {
        assertThat(violations(AuthGuardRules.endpointsDeclareAuthorization(GOOD_CONFIG), GOOD)).isEmpty();
        assertThat(offenders(AuthGuardRules.endpointsDeclareAuthorization(BAD_CONFIG)))
                .containsExactly("bad.BadItemController.unannotated");
    }

    @Test
    void ag01_allowlistedEndpointIsAccepted() {
        AuthGuardConfig allowlisted = AuthGuardConfig.forBasePackage(F)
                .jwtConfigClass(F + ".bad.BadJwtConfig")
                .ownershipGuard(F + ".common.ItemGuard")
                .ownershipExemptAnnotation(F + ".common.Exempt")
                .allowEndpointWithoutAuthorization(F + ".bad.BadItemController#unannotated")
                .build();

        assertThat(violations(AuthGuardRules.endpointsDeclareAuthorization(allowlisted), BAD)).isEmpty();
    }

    @Test
    void ag02_controllerUsingARepositoryIsFlagged() {
        assertThat(violations(AuthGuardRules.controllersDoNotUsePersistence(GOOD_CONFIG), GOOD)).isEmpty();
        List<String> bad = violations(AuthGuardRules.controllersDoNotUsePersistence(BAD_CONFIG), BAD);
        assertThat(bad).isNotEmpty().allMatch(line -> line.contains("BadItemController") && line.contains("ItemRepository"));
        assertThat(bad).anyMatch(line -> line.contains("BadItemController.direct()"));
    }

    @Test
    void ag03_tokenParsingOutsideTheJwtClassIsFlagged() {
        assertThat(violations(AuthGuardRules.jwtDecodingInOneClass(GOOD_CONFIG), GOOD)).isEmpty();
        List<String> bad = violations(AuthGuardRules.jwtDecodingInOneClass(BAD_CONFIG), BAD);
        assertThat(bad).isNotEmpty().allMatch(line -> line.contains("RogueTokenReader"));
    }

    @Test
    void ag03_missingJwtClassIsFlagged() {
        AuthGuardConfig missing = config(F + ".good.NoSuchJwtConfig");

        // ArchUnit refuses to pass a rule that checked nothing, so a missing class cannot pass silently.
        assertThatThrownBy(() -> AuthGuardRules.jwtDecodingInOneClass(missing).evaluate(GOOD))
                .hasMessageContaining("failed to check any classes");
    }

    @Test
    void ag04_sharedSecretVerificationIsFlagged() {
        assertThat(violations(AuthGuardRules.jwtVerificationIsAsymmetric(GOOD_CONFIG), GOOD)).isEmpty();
        assertThat(offenders(AuthGuardRules.jwtVerificationIsAsymmetric(BAD_CONFIG)))
                .containsExactly("bad.BadJwtConfig.jwtDecoder");
    }

    @Test
    void ag05_unguardedReadsOfOwnedDataAreFlagged() {
        assertThat(violations(AuthGuardRules.ownedDataGoesThroughGuard(GOOD_CONFIG), GOOD)).isEmpty();
        assertThat(offenders(AuthGuardRules.ownedDataGoesThroughGuard(BAD_CONFIG))).containsExactlyInAnyOrder(
                "bad.BadItemService.get",
                "bad.BadItemService.getViaLambda",
                "bad.BadItemService.getViaMethodReference",
                "bad.BadItemService.all",
                "bad.BadItemService.allForUsers",
                "bad.BadItemService.blankReason",
                "bad.BadItemController.direct");
    }

    @Test
    void ag06_privilegedFieldInNonAdminEndpointIsFlagged() {
        assertThat(violations(AuthGuardRules.privilegedFieldsOnlyInAdminEndpoints(GOOD_CONFIG), GOOD)).isEmpty();
        assertThat(offenders(AuthGuardRules.privilegedFieldsOnlyInAdminEndpoints(BAD_CONFIG)))
                .containsExactly("bad.BadItemController.updateProfile");
    }

    @Test
    void ag07_exemptionsOffTheAllowlistOrWithAnotherReasonAreFlagged() {
        assertThat(violations(AuthGuardRules.ownershipExemptionsAreAllowlisted(GOOD_CONFIG), GOOD)).isEmpty();
        assertThat(offenders(AuthGuardRules.ownershipExemptionsAreAllowlisted(BAD_CONFIG)))
                .containsExactlyInAnyOrder("bad.BadItemService.notReviewed", "bad.BadItemService.blankReason");
    }

    @Test
    void ag07_staleAllowlistEntriesAreReported() {
        AuthGuardConfig stale = config(F + ".good.GoodJwtConfig", Map.of(
                F + ".good.GoodItemService.forNightlyJob(long)", "system job: reads an item by an id that never comes from a request",
                F + ".good.GoodItemService.removedLongAgo(long)", "no longer exists"));

        assertThat(AuthGuardRules.staleExemptionAllowlistEntries(GOOD_CONFIG, GOOD)).isEmpty();
        assertThat(AuthGuardRules.staleExemptionAllowlistEntries(stale, GOOD))
                .containsExactly(F + ".good.GoodItemService.removedLongAgo(long)");
    }

    @Test
    void allowlistFileFormatIsStrict() {
        assertThat(ExemptionAllowlist.parse(List.of("# comment", "", "a.B.c(long) | why"), "test"))
                .containsExactly(Map.entry("a.B.c(long)", "why"));
        assertThatThrownBy(() -> ExemptionAllowlist.parse(List.of("a.B.c(long) without reason"), "test"))
                .hasMessageContaining("test:1");
        assertThatThrownBy(() -> ExemptionAllowlist.parse(List.of("a.B.c(long) | x", "a.B.c(long) | y"), "test"))
                .hasMessageContaining("duplicate");
    }

    @Test
    void misspeltConfiguredClassesAreReported() {
        AuthGuardConfig typo = AuthGuardConfig.forBasePackage(F)
                .jwtConfigClass(F + ".good.GoodJwtConfig")
                .ownershipGuard(F + ".common.ItemGaurd")
                .ownedRepository(F + ".common.ItemRepository")
                .ownershipExemptAnnotation(F + ".common.Exempt")
                .build();

        assertThat(AuthGuardRules.missingConfiguredClasses(GOOD_CONFIG, GOOD)).isEmpty();
        assertThat(AuthGuardRules.missingConfiguredClasses(typo, GOOD)).containsExactly(F + ".common.ItemGaurd");
    }

    @Test
    void everyViolationEndsWithASourceLocation() {
        for (ArchRule rule : AuthGuardRules.all(BAD_CONFIG).values()) {
            for (String line : violations(rule, BAD)) {
                assertThat(LOCATION.matcher(line).find()).as("location in: %s", line).isTrue();
            }
        }
    }
}
