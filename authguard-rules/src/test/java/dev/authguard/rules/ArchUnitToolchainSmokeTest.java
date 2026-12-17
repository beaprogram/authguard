package dev.authguard.rules;

import static org.assertj.core.api.Assertions.assertThat;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.Test;

/**
 * Phase 0 smoke test. It proves ArchUnit can parse ledger-api class files built for this JDK.
 * If the JDK class file version is newer than ArchUnit supports, the import comes back empty
 * and every real rule in Phase 3 would pass vacuously. This test stops that from happening silently.
 */
class ArchUnitToolchainSmokeTest {

    @Test
    void archUnitImportsLedgerApiClasses() {
        JavaClasses classes = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages("dev.authguard.ledger");

        assertThat(classes).isNotEmpty();
        assertThat(classes.contain("dev.authguard.ledger.LedgerApiApplication")).isTrue();
    }
}
