package dev.authguard.ledger.api;

import dev.authguard.ledger.api.dto.ApiDtos.PageResponse;
import dev.authguard.ledger.api.dto.ApiDtos.TransactionResponse;
import dev.authguard.ledger.api.dto.ApiDtos.TransferRequest;
import dev.authguard.ledger.security.AuthenticatedUser;
import dev.authguard.ledger.service.TransactionService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class TransactionController {

    private final TransactionService transactionService;

    public TransactionController(TransactionService transactionService) {
        this.transactionService = transactionService;
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @GetMapping("/transactions")
    public PageResponse<TransactionResponse> list(
            AuthenticatedUser caller,
            @RequestParam(required = false) Long accountId,
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return PageResponse.from(transactionService.listOwn(accountId, caller, page, size), TransactionResponse::from);
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @GetMapping("/transactions/search")
    public List<TransactionResponse> search(AuthenticatedUser caller,
                                            @RequestParam @NotBlank @Size(max = 100) String q) {
        return transactionService.search(q, caller).stream().map(TransactionResponse::from).toList();
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @PostMapping("/transfers")
    @ResponseStatus(HttpStatus.CREATED)
    public TransactionResponse transfer(AuthenticatedUser caller, @Valid @RequestBody TransferRequest request) {
        return TransactionResponse.from(transactionService.transfer(caller, request.fromAccountId(),
                request.toAccountId(), request.amount(), request.description()));
    }
}
