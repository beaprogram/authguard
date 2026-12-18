package dev.authguard.ledger.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.testcontainers.utility.DockerImageName;

/** Reads image pins from the repo's images.env so tests use exactly the digest Compose and CI use. */
public final class PinnedImages {

    private PinnedImages() {
    }

    public static DockerImageName get(String key) {
        String ref = read(key);
        // images.env uses "name:tag@sha256:digest". Testcontainers wants "name@sha256:digest";
        // the digest alone fully identifies the image.
        int at = ref.indexOf('@');
        String name = ref.substring(0, at);
        int colon = name.lastIndexOf(':');
        if (colon > name.lastIndexOf('/')) {
            name = name.substring(0, colon);
        }
        return DockerImageName.parse(name + ref.substring(at));
    }

    static String read(String key) {
        Path file = locate();
        try {
            return Files.readAllLines(file).stream()
                    .map(String::trim)
                    .filter(line -> line.startsWith(key + "="))
                    .map(line -> line.substring(key.length() + 1))
                    .findFirst()
                    .orElseThrow(() -> new IllegalStateException(key + " not found in " + file));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Path locate() {
        for (Path dir = Path.of("").toAbsolutePath(); dir != null; dir = dir.getParent()) {
            Path candidate = dir.resolve("images.env");
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
        }
        throw new IllegalStateException("images.env not found above " + Path.of("").toAbsolutePath());
    }
}
