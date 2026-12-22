# benchmark

Every number reported anywhere in this repo is produced here by a script.

| File | Purpose |
|------|---------|
| `ground-truth.yaml` | The flaws planted on the `vulnerable` branch: location, CWE, OWASP category, exploit test |
| `ground_truth.py` | Validates the ground truth; `--ref vulnerable --fix` recomputes line numbers from anchors |
| `verify_exploits.py` | Runs every exploit test on `main` and `vulnerable`; each must pass on `main` and fail on `vulnerable` |
| `results/` | Script output only. `exploit-verification.md` and `.json` come from `make exploits` |
| `score.py` | Scanner scoring against the ground truth (Phase 5) |

```sh
make ground-truth   # anchors and line numbers match the vulnerable branch
make exploits       # exploit matrix, writes results/exploit-verification.*
```

See [docs/decisions.md, D12](../docs/decisions.md) for the branch model and the rules for exploit tests.
