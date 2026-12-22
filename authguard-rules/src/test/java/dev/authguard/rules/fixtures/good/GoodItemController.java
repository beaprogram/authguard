package dev.authguard.rules.fixtures.good;

import dev.authguard.rules.fixtures.common.Item;
import dev.authguard.rules.fixtures.common.ProfileUpdate;
import dev.authguard.rules.fixtures.common.RenameRequest;
import jakarta.annotation.security.PermitAll;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/items")
public class GoodItemController {

    private final GoodItemService service;

    public GoodItemController(GoodItemService service) {
        this.service = service;
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @GetMapping("/{id}")
    public Item get(@PathVariable long id) {
        return service.get(id, 1L);
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @PatchMapping("/{id}")
    public Item rename(@PathVariable long id, @RequestBody RenameRequest request) {
        return service.rename(id, 1L, request.name());
    }

    @PreAuthorize("hasRole('ADMIN')")
    @PatchMapping("/users/{id}")
    public void adminUpdatesProfile(@PathVariable long id, @RequestBody ProfileUpdate update) {
    }

    @PermitAll
    @GetMapping("/public")
    public List<String> publicInfo() {
        return List.of("ok");
    }
}
