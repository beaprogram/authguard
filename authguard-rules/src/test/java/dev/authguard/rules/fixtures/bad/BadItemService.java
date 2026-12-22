package dev.authguard.rules.fixtures.bad;

import dev.authguard.rules.fixtures.common.Exempt;
import dev.authguard.rules.fixtures.common.Item;
import dev.authguard.rules.fixtures.common.ItemRepository;
import java.util.List;
import java.util.Optional;
import org.springframework.security.access.prepost.PreAuthorize;

public class BadItemService {

    private final ItemRepository items;

    public BadItemService(ItemRepository items) {
        this.items = items;
    }

    public Item get(long id) {
        return items.findById(id).orElseThrow();
    }

    public Item getViaLambda(long id) {
        return Optional.of(id).flatMap(x -> items.findById(x)).orElseThrow();
    }

    public Item getViaMethodReference(long id) {
        return Optional.of(id).flatMap(items::findById).orElseThrow();
    }

    public List<Item> all() {
        return items.findAll();
    }

    @PreAuthorize("hasAnyRole('USER', 'ADMIN')")
    public List<Item> allForUsers() {
        return items.findAll();
    }

    @Exempt("support tooling needs to read any item")
    public Item notReviewed(long id) {
        return items.findById(id).orElseThrow();
    }

    @Exempt("")
    public Item blankReason(long id) {
        return items.findById(id).orElseThrow();
    }
}
