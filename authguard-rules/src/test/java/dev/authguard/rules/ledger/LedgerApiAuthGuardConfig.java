package dev.authguard.rules.ledger;

import dev.authguard.rules.AuthGuardConfig;

/** How ledger-api maps onto AuthGuard's conventions (decisions D7 and D14). */
final class LedgerApiAuthGuardConfig {

    static final String BASE_PACKAGE = "dev.authguard.ledger";

    static final AuthGuardConfig CONFIG = AuthGuardConfig.forBasePackage(BASE_PACKAGE)
            .jwtConfigClass("dev.authguard.ledger.security.JwtConfig")
            .ownershipGuard("dev.authguard.ledger.service.OwnershipGuard")
            .ownershipExemptAnnotation("dev.authguard.ledger.service.OwnershipExempt")
            .ownedRepository("dev.authguard.ledger.repository.AccountRepository")
            .ownedRepository("dev.authguard.ledger.repository.TransactionRepository")
            .ownedRepository("dev.authguard.ledger.repository.UserRepository")
            .privilegedFieldType("dev.authguard.ledger.domain.Role")
            .build();

    private LedgerApiAuthGuardConfig() {
    }
}
