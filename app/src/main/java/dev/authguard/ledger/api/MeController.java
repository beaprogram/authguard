package dev.authguard.ledger.api;

import dev.authguard.ledger.api.dto.ApiDtos.UpdateProfileRequest;
import dev.authguard.ledger.api.dto.ApiDtos.UserResponse;
import dev.authguard.ledger.security.AuthenticatedUser;
import dev.authguard.ledger.service.UserService;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/me")
public class MeController {

    private final UserService userService;

    public MeController(UserService userService) {
        this.userService = userService;
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @GetMapping
    public UserResponse me(AuthenticatedUser caller) {
        return UserResponse.from(userService.me(caller));
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @PatchMapping
    public UserResponse update(AuthenticatedUser caller, @Valid @RequestBody UpdateProfileRequest request) {
        return UserResponse.from(userService.updateDisplayName(caller, request.displayName()));
    }
}
