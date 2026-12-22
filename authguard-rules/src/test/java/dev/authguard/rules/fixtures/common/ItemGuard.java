package dev.authguard.rules.fixtures.common;

public class ItemGuard {

    private final ItemRepository items;

    public ItemGuard(ItemRepository items) {
        this.items = items;
    }

    public Item owned(long id, long callerId) {
        return items.findById(id).filter(i -> i.getOwnerId() == callerId).orElseThrow();
    }
}
