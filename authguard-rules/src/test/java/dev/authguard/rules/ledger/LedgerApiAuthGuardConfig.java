package dev.authguard.rules.ledger;

import dev.authguard.rules.AuthGuardConfig;
import dev.authguard.rules.ExemptionAllowlist;
import java.nio.file.Path;

/** How ledger-api maps onto AuthGuard's conventions (decisions D7 and D14). */
final class LedgerApiAuthGuardConfig {

    static final String BASE_PACKAGE = "dev.authguard.ledger";

    /** Relative to the authguard-rules module, which is the working directory of its tests. */
    static final Path EXEMPTION_ALLOWLIST = Path.of("config", "ledger-api", "ownership-exemptions.txt");

    static final AuthGuardConfig CONFIG = AuthGuardConfig.forBasePackage(BASE_PACKAGE)
            .jwtConfigClass("dev.authguard.ledger.security.JwtConfig")
            .ownershipGuard("dev.authguard.ledger.service.OwnershipGuard")
            .ownershipExemptAnnotation("dev.authguard.ledger.service.OwnershipExempt")
            .ownershipExemptionAllowlist(ExemptionAllowlist.load(EXEMPTION_ALLOWLIST))
            .ownedRepository("dev.authguard.ledger.repository.AccountRepository")
            .ownedRepository("dev.authguard.ledger.repository.TransactionRepository")
            .ownedRepository("dev.authguard.ledger.repository.UserRepository")
            .privilegedFieldType("dev.authguard.ledger.domain.Role")
            .build();

    private LedgerApiAuthGuardConfig() {
    }
}
