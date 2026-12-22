package dev.authguard.rules.fixtures.good;

import dev.authguard.rules.fixtures.common.Exempt;
import dev.authguard.rules.fixtures.common.Item;
import dev.authguard.rules.fixtures.common.ItemGuard;
import dev.authguard.rules.fixtures.common.ItemRepository;
import java.util.List;
import java.util.Optional;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;

public class GoodItemService {

    private final ItemRepository items;
    private final ItemGuard guard;

    public GoodItemService(ItemRepository items, ItemGuard guard) {
        this.items = items;
        this.guard = guard;
    }

    public Item get(long id, long callerId) {
        return guard.owned(id, callerId);
    }

    /** The read sits in a lambda body and the guard runs first; both count for this method. */
    public Item checkedViaLambda(long id, long callerId) {
        guard.owned(id, callerId);
        return Optional.of(id).flatMap(x -> items.findById(x)).orElseThrow();
    }

    public List<Item> mine(long callerId) {
        return items.findByOwnerId(callerId);
    }

    public Item rename(long id, long callerId, String name) {
        Item item = guard.owned(id, callerId);
        item.rename(name);
        return items.save(item);
    }

    @PreAuthorize("hasRole('ADMIN')")
    public List<Item> all() {
        return items.findAll();
    }

    @Secured("ROLE_ADMIN")
    public Item anyById(long id) {
        return items.findById(id).orElseThrow();
    }

    @Exempt("system job: reads an item by an id that never comes from a request")
    public Item forNightlyJob(long id) {
        return items.findById(id).orElseThrow();
    }
}
