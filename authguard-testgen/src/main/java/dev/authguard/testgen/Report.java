package dev.authguard.testgen;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.json.JsonMapper;

/** Writes the results of a run as JSON, for benchmark/verify_authz.py and the Phase 5 scoring. */
public final class Report {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private Report() {
    }

    public static void write(Path file, String application, List<CheckResult> results) {
        List<Map<String, Object>> rows = new ArrayList<>();
        for (CheckResult r : results) {
            Check c = r.check();
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("kind", c.kind().name().toLowerCase(java.util.Locale.ROOT));
            row.put("endpoint", c.endpoint());
            row.put("case", c.caseName());
            row.put("persona", c.persona());
            row.put("expected", c.expected() == null ? null : c.expected().label());
            row.put("status", r.status());
            row.put("passed", r.passed());
            row.put("detail", r.detail());
            rows.add(row);
        }
        Map<String, Object> report = new LinkedHashMap<>();
        report.put("tool", "authguard-testgen");
        report.put("application", application);
        report.put("checks", results.size());
        report.put("passed", results.stream().filter(CheckResult::passed).count());
        report.put("failed", results.stream().filter(r -> !r.passed()).count());
        report.put("results", rows);
        try {
            Files.createDirectories(file.toAbsolutePath().getParent());
            Files.writeString(file, JSON.writerWithDefaultPrettyPrinter().writeValueAsString(report) + "\n", StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
