package dev.authguard.rules.fixtures.bad;

import dev.authguard.rules.fixtures.common.Item;
import dev.authguard.rules.fixtures.common.ItemRepository;
import dev.authguard.rules.fixtures.common.ProfileUpdate;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/bad")
public class BadItemController {

    private final ItemRepository items;

    public BadItemController(ItemRepository items) {
        this.items = items;
    }

    @GetMapping("/unannotated")
    public List<String> unannotated() {
        return List.of();
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @GetMapping("/direct")
    public List<Item> direct() {
        return items.findAll();
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    @PatchMapping("/me")
    public void updateProfile(@RequestBody ProfileUpdate update) {
    }
}
