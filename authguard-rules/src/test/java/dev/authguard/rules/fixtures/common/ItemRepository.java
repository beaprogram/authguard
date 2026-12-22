package dev.authguard.rules.fixtures.common;

import java.util.List;
import java.util.Optional;
import org.springframework.data.repository.Repository;

public interface ItemRepository extends Repository<Item, Long> {

    Optional<Item> findById(Long id);

    List<Item> findByOwnerId(Long ownerId);

    List<Item> findAll();

    Item save(Item item);
}
