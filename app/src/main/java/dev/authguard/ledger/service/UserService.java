package dev.authguard.ledger.service;

import dev.authguard.ledger.domain.AppUser;
import dev.authguard.ledger.domain.Role;
import dev.authguard.ledger.repository.UserRepository;
import dev.authguard.ledger.security.AuthenticatedUser;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class UserService {

    private final UserRepository users;

    public UserService(UserRepository users) {
        this.users = users;
    }

    @OwnershipExempt("loads the caller's own user row by the authenticated id")
    @Transactional(readOnly = true)
    public AppUser me(AuthenticatedUser caller) {
        return users.findById(caller.id()).orElseThrow(() -> new NotFoundException("User not found"));
    }

    /** Self-service profile update. Only the display name is changeable; role is not a parameter. */
    @Transactional
    public AppUser updateDisplayName(AuthenticatedUser caller, String displayName) {
        AppUser user = me(caller);
        user.setDisplayName(displayName);
        return user;
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Transactional(readOnly = true)
    public List<AppUser> listAll() {
        return users.findAllByOrderByIdAsc();
    }

    @PreAuthorize("hasRole('ADMIN')")
    @Transactional
    public AppUser changeRole(AuthenticatedUser caller, long userId, Role role) {
        if (caller.id() == userId) {
            // Prevents an admin from locking the system out by demoting the last admin (themself).
            throw new BusinessRuleException("Admins cannot change their own role");
        }
        AppUser user = users.findById(userId).orElseThrow(() -> new NotFoundException("User not found"));
        user.setRole(role);
        return user;
    }
}
