package dev.authguard.rules.fixtures.common;

public class Item {

    private final long id;
    private final long ownerId;
    private String name;

    public Item(long id, long ownerId, String name) {
        this.id = id;
        this.ownerId = ownerId;
        this.name = name;
    }

    public long getId() {
        return id;
    }

    public long getOwnerId() {
        return ownerId;
    }

    public void rename(String name) {
        this.name = name;
    }
}
