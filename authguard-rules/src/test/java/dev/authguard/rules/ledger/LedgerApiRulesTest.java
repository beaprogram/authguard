package dev.authguard.rules.ledger;

import static org.assertj.core.api.Assertions.assertThat;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.lang.ArchRule;
import dev.authguard.rules.AuthGuardRules;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Applies every AuthGuard rule to the compiled ledger-api classes. Passes on main and fails on
 * the vulnerable branch. Also writes target/authguard/archunit-violations.json for
 * benchmark/verify_rules.py and the Phase 5 scoring.
 */
class LedgerApiRulesTest {

    static final Path REPORT = Path.of("target", "authguard", "archunit-violations.json");

    private static final Pattern CLASS = Pattern.compile("\\b((?:[a-z_][\\w]*\\.)+)[A-Z][\\w]*");
    private static final Pattern LOCATION = Pattern.compile("\\((\\w+\\.java):(\\d+)\\)");

    private static JavaClasses classes;
    private static final Map<String, ArchRule> RULES = AuthGuardRules.all(LedgerApiAuthGuardConfig.CONFIG);
    private static final Map<String, List<String>> VIOLATIONS = new LinkedHashMap<>();

    @BeforeAll
    static void evaluateAllRules() throws IOException {
        classes = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages(LedgerApiAuthGuardConfig.BASE_PACKAGE);
        RULES.forEach((id, rule) -> VIOLATIONS.put(id, rule.evaluate(classes).getFailureReport().getDetails()));
        writeReport();
    }

    static Stream<String> ruleIds() {
        return RULES.keySet().stream();
    }

    @Test
    void configuredClassesExist() {
        assertThat(AuthGuardRules.missingConfiguredClasses(LedgerApiAuthGuardConfig.CONFIG, classes)).isEmpty();
    }

    @Test
    void exemptionAllowlistHasNoStaleEntries() {
        assertThat(AuthGuardRules.staleExemptionAllowlistEntries(LedgerApiAuthGuardConfig.CONFIG, classes))
                .as("entries in %s without a matching @OwnershipExempt method", LedgerApiAuthGuardConfig.EXEMPTION_ALLOWLIST)
                .isEmpty();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("ruleIds")
    void rule(String id) {
        assertThat(VIOLATIONS.get(id))
                .as("%s%nviolations:%n%s", RULES.get(id).getDescription(), String.join(System.lineSeparator(), VIOLATIONS.get(id)))
                .isEmpty();
    }

    private static void writeReport() throws IOException {
        List<String> entries = new ArrayList<>();
        VIOLATIONS.forEach((id, lines) -> {
            for (String line : lines) {
                entries.add("    {\"rule\": " + json(id)
                        + ", \"source_file\": " + json(sourceFile(line))
                        + ", \"line\": " + lineNumber(line)
                        + ", \"message\": " + json(line) + "}");
            }
        });
        Files.createDirectories(REPORT.getParent());
        Files.writeString(REPORT, "{\n  \"tool\": \"authguard-archunit\",\n  \"violations\": [\n"
                + String.join(",\n", entries) + "\n  ]\n}\n", StandardCharsets.UTF_8);
    }

    /** Package path of the first class named in the message plus the file from its location. */
    static String sourceFile(String message) {
        Matcher type = CLASS.matcher(message);
        Matcher location = LOCATION.matcher(message);
        if (!type.find() || !location.find()) {
            return "";
        }
        return type.group(1).replace('.', '/') + location.group(1);
    }

    static int lineNumber(String message) {
        Matcher location = LOCATION.matcher(message);
        int line = 0;
        while (location.find()) {
            line = Integer.parseInt(location.group(2));
        }
        return line;
    }

    private static String json(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.append('"').toString();
    }
}
