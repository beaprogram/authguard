package dev.authguard.ledger.api.dto;

import dev.authguard.ledger.domain.Account;
import dev.authguard.ledger.domain.AppUser;
import dev.authguard.ledger.domain.LedgerTransaction;
import dev.authguard.ledger.domain.Role;
import dev.authguard.ledger.domain.TransactionType;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.function.Function;
import org.springframework.data.domain.Page;

/**
 * Request and response shapes. Requests are explicit allowlists of writable fields, which is
 * the control against mass assignment (CWE-915): there is no request field for role or owner.
 */
public final class ApiDtos {

    private ApiDtos() {
    }

    // ---- requests

    public record UpdateProfileRequest(@NotBlank @Size(max = 100) String displayName) {
    }

    public record CreateAccountRequest(
            @NotBlank @Size(max = 100) String name,
            @NotNull @Pattern(regexp = "^[A-Z]{3}$") String currency) {
    }

    public record PostTransactionRequest(
            @NotNull TransactionType type,
            @NotNull @Positive @Digits(integer = 15, fraction = 2) BigDecimal amount,
            @Size(max = 200) String description) {
    }

    public record TransferRequest(
            @NotNull Long fromAccountId,
            @NotNull Long toAccountId,
            @NotNull @Positive @Digits(integer = 15, fraction = 2) BigDecimal amount,
            @Size(max = 200) String description) {
    }

    public record ChangeRoleRequest(@NotNull Role role) {
    }

    // ---- responses

    /** Returned to the user themself and to admins only: it carries the contact email. */
    public record UserResponse(long id, String username, String displayName, String email, Role role) {
        public static UserResponse from(AppUser user) {
            return new UserResponse(user.getId(), user.getUsername(), user.getDisplayName(), user.getEmail(),
                    user.getRole());
        }
    }

    public record AccountResponse(long id, String name, String currency, BigDecimal balance) {
        public static AccountResponse from(Account account) {
            return new AccountResponse(account.getId(), account.getName(), account.getCurrency(), account.getBalance());
        }
    }

    /** Admin view adds the owner id. */
    public record AdminAccountResponse(long id, long ownerId, String name, String currency, BigDecimal balance) {
        public static AdminAccountResponse from(Account account) {
            return new AdminAccountResponse(account.getId(), account.getOwnerId(), account.getName(),
                    account.getCurrency(), account.getBalance());
        }
    }

    public record TransactionResponse(long id, long accountId, TransactionType type, BigDecimal amount,
                                      String description, Long counterpartyAccountId, Instant createdAt) {
        public static TransactionResponse from(LedgerTransaction t) {
            return new TransactionResponse(t.getId(), t.getAccountId(), t.getType(), t.getAmount(),
                    t.getDescription(), t.getCounterpartyAccountId(), t.getCreatedAt());
        }
    }

    public record PageResponse<T>(List<T> items, int page, int size, long totalElements) {
        public static <E, T> PageResponse<T> from(Page<E> page, Function<E, T> mapper) {
            return new PageResponse<>(page.getContent().stream().map(mapper).toList(),
                    page.getNumber(), page.getSize(), page.getTotalElements());
        }
    }
}
