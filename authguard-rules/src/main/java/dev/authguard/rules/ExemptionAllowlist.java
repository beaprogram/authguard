package dev.authguard.rules;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads the reviewed list of ownership exemptions (rule AG-ARCH-07).
 *
 * <p>Format: one entry per line, {@code <method full name> | <reason>}. The method full name is
 * ArchUnit's {@code JavaMethod.getFullName()}, for example
 * {@code com.example.Service.load(long, java.lang.String)}. The reason must equal the value of the
 * exemption annotation on that method. Blank lines and lines starting with {@code #} are ignored.
 */
public final class ExemptionAllowlist {

    private ExemptionAllowlist() {
    }

    public static Map<String, String> load(Path file) {
        try {
            return parse(Files.readAllLines(file, StandardCharsets.UTF_8), file.toString());
        } catch (IOException e) {
            throw new UncheckedIOException("cannot read ownership exemption allowlist " + file, e);
        }
    }

    static Map<String, String> parse(List<String> lines, String source) {
        Map<String, String> entries = new LinkedHashMap<>();
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i).strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int separator = line.indexOf(" | ");
            if (separator < 0) {
                throw new IllegalArgumentException(source + ":" + (i + 1) + ": expected '<method> | <reason>'");
            }
            String method = line.substring(0, separator).strip();
            String reason = line.substring(separator + 3).strip();
            if (method.isEmpty() || reason.isEmpty()) {
                throw new IllegalArgumentException(source + ":" + (i + 1) + ": method and reason must not be empty");
            }
            if (entries.put(method, reason) != null) {
                throw new IllegalArgumentException(source + ":" + (i + 1) + ": duplicate entry for " + method);
            }
        }
        return Map.copyOf(entries);
    }
}
