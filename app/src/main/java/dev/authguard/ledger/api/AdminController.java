package dev.authguard.ledger.api;

import dev.authguard.ledger.api.dto.ApiDtos.AdminAccountResponse;
import dev.authguard.ledger.api.dto.ApiDtos.ChangeRoleRequest;
import dev.authguard.ledger.api.dto.ApiDtos.UserResponse;
import dev.authguard.ledger.security.AuthenticatedUser;
import dev.authguard.ledger.service.AccountService;
import dev.authguard.ledger.service.UserService;
import jakarta.validation.Valid;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Three independent layers protect these routes: URL rule, these annotations, and service-level @PreAuthorize. */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final UserService userService;
    private final AccountService accountService;

    public AdminController(UserService userService, AccountService accountService) {
        this.userService = userService;
        this.accountService = accountService;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/users")
    public List<UserResponse> users() {
        return userService.listAll().stream().map(UserResponse::from).toList();
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PatchMapping("/users/{id}/role")
    public UserResponse changeRole(AuthenticatedUser caller, @PathVariable long id,
                                   @Valid @RequestBody ChangeRoleRequest request) {
        return UserResponse.from(userService.changeRole(caller, id, request.role()));
    }

    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/accounts")
    public List<AdminAccountResponse> accounts() {
        return accountService.listAll().stream().map(AdminAccountResponse::from).toList();
    }
}
