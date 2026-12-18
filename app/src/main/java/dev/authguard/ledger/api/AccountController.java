package dev.authguard.ledger.api;

import dev.authguard.ledger.api.dto.ApiDtos.AccountResponse;
import dev.authguard.ledger.api.dto.ApiDtos.CreateAccountRequest;
import dev.authguard.ledger.api.dto.ApiDtos.PageResponse;
import dev.authguard.ledger.api.dto.ApiDtos.PostTransactionRequest;
import dev.authguard.ledger.api.dto.ApiDtos.TransactionResponse;
import dev.authguard.ledger.security.AuthenticatedUser;
import dev.authguard.ledger.service.AccountService;
import dev.authguard.ledger.service.TransactionService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountService accountService;
    private final TransactionService transactionService;

    public AccountController(AccountService accountService, TransactionService transactionService) {
        this.accountService = accountService;
        this.transactionService = transactionService;
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @GetMapping
    public List<AccountResponse> list(AuthenticatedUser caller) {
        return accountService.listOwn(caller).stream().map(AccountResponse::from).toList();
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public AccountResponse create(AuthenticatedUser caller, @Valid @RequestBody CreateAccountRequest request) {
        return AccountResponse.from(accountService.create(caller, request.name(), request.currency()));
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @GetMapping("/{id}")
    public AccountResponse get(AuthenticatedUser caller, @PathVariable long id) {
        return AccountResponse.from(accountService.getOwn(id, caller));
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @GetMapping("/{id}/transactions")
    public PageResponse<TransactionResponse> transactions(
            AuthenticatedUser caller,
            @PathVariable long id,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return PageResponse.from(transactionService.listForAccount(id, caller, page, size), TransactionResponse::from);
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @PostMapping("/{id}/transactions")
    @ResponseStatus(HttpStatus.CREATED)
    public TransactionResponse post(AuthenticatedUser caller, @PathVariable long id,
                                    @Valid @RequestBody PostTransactionRequest request) {
        return TransactionResponse.from(transactionService.post(
                id, caller, request.type(), request.amount(), request.description()));
    }
}
