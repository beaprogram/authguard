# benchmark

Every number reported anywhere in this repo is produced here by a script.

| File | Purpose |
|------|---------|
| `ground-truth.yaml` | The flaws planted on the `vulnerable` branch: location, CWE, OWASP category, exploit test |
| `ground_truth.py` | Validates the ground truth; `--ref vulnerable --fix` recomputes line numbers from anchors |
| `verify_exploits.py` | Runs every exploit test on `main` and `vulnerable`; each must pass on `main` and fail on `vulnerable` |
| `verify_rules.py` | Runs the AuthGuard rules on `main` and `vulnerable`; `main` must be clean, `vulnerable` must fail |
| `verify_authz.py` | Runs the generated authorization checks on `main` and `vulnerable`; all must pass on `main`; maps failures on `vulnerable` to flaws |
| `worktrees.py` | Shared helpers: git calls and detached worktrees under `$AUTHGUARD_CACHE/worktrees` |
| `results/` | Script output only: `exploit-verification.*` from `make exploits`, `rules-verification.*` and `rules-<ref>-*.json` from `make rules-verify`, `authz-verification.*` and `authz-<ref>.json` from `make authz-verify` |
| `score.py` | Scanner scoring against the ground truth (Phase 5) |

```sh
make ground-truth   # anchors and line numbers match the vulnerable branch
make exploits       # exploit matrix, writes results/exploit-verification.*
make rules-verify   # rules matrix, writes results/rules-verification.* and raw findings per ref
make authz-verify   # generated authorization checks, writes results/authz-verification.* and raw reports per ref
```

See [docs/decisions.md, D12](../docs/decisions.md) for the branch model and the rules for exploit tests.
