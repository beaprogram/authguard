package dev.authguard.testgen.ledger;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/** PostgreSQL in Testcontainers, pinned by digest from images.env (decisions D4). */
@TestConfiguration(proxyBeanMethods = false)
class PinnedPostgres {

    @Bean
    @ServiceConnection
    PostgreSQLContainer postgres() {
        return new PostgreSQLContainer(DockerImageName.parse(pinnedImage("POSTGRES_IMAGE")).asCompatibleSubstituteFor("postgres"));
    }

    /** "name:tag@sha256:..." from images.env, as "name@sha256:..." so the digest is what gets pulled. */
    static String pinnedImage(String key) {
        Path imagesEnv = Path.of("..", "images.env");
        try {
            String value = Files.readAllLines(imagesEnv).stream()
                    .filter(line -> line.startsWith(key + "="))
                    .map(line -> line.substring(key.length() + 1).trim())
                    .findFirst()
                    .orElseThrow(() -> new IllegalStateException(key + " missing from " + imagesEnv.toAbsolutePath()));
            String name = value.substring(0, value.indexOf('@'));
            String repository = name.contains(":") ? name.substring(0, name.lastIndexOf(':')) : name;
            return repository + value.substring(value.indexOf('@'));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
