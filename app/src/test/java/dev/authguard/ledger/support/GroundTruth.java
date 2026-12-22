package dev.authguard.ledger.support;

import java.util.List;
import java.util.Map;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/**
 * Reads benchmark/ground-truth.yaml. Exploit tests take planted values (for example the
 * hard-coded signing secret) from there, so no planted secret is copied into test code.
 */
public final class GroundTruth {

    private GroundTruth() {
    }

    @SuppressWarnings("unchecked")
    public static String plantedValue(String flawId) {
        Map<String, Object> doc = new Yaml(new SafeConstructor(new LoaderOptions()))
                .load(RepoFiles.read("benchmark/ground-truth.yaml"));
        for (Map<String, Object> flaw : (List<Map<String, Object>>) doc.get("flaws")) {
            if (flawId.equals(flaw.get("id"))) {
                Object value = flaw.get("planted_value");
                if (value == null) {
                    throw new IllegalStateException(flawId + " has no planted_value in ground-truth.yaml");
                }
                return value.toString();
            }
        }
        throw new IllegalStateException(flawId + " not found in ground-truth.yaml");
    }
}
