package dev.authguard.rules.fixtures.good;

import dev.authguard.rules.fixtures.common.ProfileUpdate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Authorization declared once on the class covers every method. */
@RestController
@RequestMapping("/admin")
@PreAuthorize("hasRole('ADMIN')")
public class GoodAdminController {

    @PatchMapping("/profile")
    public void update(@RequestBody ProfileUpdate update) {
    }
}
