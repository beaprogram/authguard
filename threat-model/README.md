# threat-model

STRIDE threat model for ledger-api.

| File | What it is |
|------|------------|
| `threats.yaml` | Source of truth: elements, data flows, trust boundaries and threats. Edit this. |
| `threats.md` | Generated summary table, with computed coverage numbers. |
| `ledger-api.threat-dragon.json` | Generated OWASP Threat Dragon v2 model. Open it in Threat Dragon (desktop or web) to see the diagram. |
| `generate.py` | Generator and checker. |
| `schema/threat-dragon-v2.schema.json` | Official Threat Dragon v2 schema, copied from OWASP Threat Dragon v2.6.2 (Apache License 2.0). |

Regenerate after editing `threats.yaml`:

```sh
make threat-model
```

`make test` runs the generator in `--check` mode. It fails if the outputs are stale, if the JSON does not validate against the schema, or if any `verified_by` entry names a test method that does not exist.

Threat Dragon has no "accepted" status, so accepted risks are exported as `Open` with score `Accepted` and the reason in the mitigation text.
