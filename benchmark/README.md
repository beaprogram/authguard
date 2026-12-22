# benchmark

Every number reported anywhere in this repo is produced here by a script.

| File | Purpose |
|------|---------|
| `ground-truth.yaml` | The flaws planted on the `vulnerable` branch: location, CWE, OWASP category, exploit test |
| `ground_truth.py` | Validates the ground truth; `--ref vulnerable --fix` recomputes line numbers from anchors |
| `verify_exploits.py` | Runs every exploit test on `main` and `vulnerable`; each must pass on `main` and fail on `vulnerable` |
| `verify_rules.py` | Runs the AuthGuard rules on `main` and `vulnerable`; `main` must be clean, `vulnerable` must fail |
| `verify_authz.py` | Runs the generated authorization checks on `main` and `vulnerable`; all must pass on `main`; maps failures on `vulnerable` to flaws |
| `flaws.py` | Builds the `vulnerable` and `holdout` branches from main plus the patches in `flaws/` (D13) |
| `flaws/` | One patch per planted flaw: `vulnerable/VULN-NN.patch`, `holdout/H-NN.patch` |
| `javasrc.py` | Finds the class and member enclosing a line of Java (ground-truth locations, scoring) |
| `run_tools.py` | Runs AuthGuard, Semgrep p/default and ZAP on one built branch; raw output in `results/raw/<branch>/` (D18) |
| `score.py` | Scores every tool against the ground truth with the D17 rule; writes `results/score.md` and `.json` |
| `zap/` | Bench Compose override and the OpenAPI-from-source generator for the ZAP API scan |
| `worktrees.py` | Shared helpers: git calls and detached worktrees under `$AUTHGUARD_CACHE/worktrees` |
| `results/` | Script output only: `exploit-verification.*` from `make exploits`, `rules-verification.*` and `rules-<ref>-*.json` from `make rules-verify`, `authz-verification.*` and `authz-<ref>.json` from `make authz-verify` |

```sh
make flaws          # rebuild the vulnerable and holdout branches from the patches
make ground-truth   # anchors, lines, classes and members match the vulnerable and holdout branches
make exploits       # exploit matrix, writes results/exploit-verification.*
make rules-verify   # rules matrix, writes results/rules-verification.* and raw findings per ref
make authz-verify   # generated authorization checks, writes results/authz-verification.* and raw reports per ref
make bench          # all tools on vulnerable and holdout, then results/score.md (from scratch)
```

## Changing a planted flaw

The branches are build output (D13); the patches are the source. To change a flaw, run `make flaws`, make a worktree of the branch, amend the flaw's commit there, and export the set again with `uv run benchmark/flaws.py export --set <set> --from-ref <commit>`. The same applies when a change on `main` makes a patch stop applying: `make flaws` fails and names it.

See [docs/decisions.md](../docs/decisions.md): D12 (exploit tests), D13 (patches), D15 (freeze and holdout), D17 (scoring rule), D18 (tool setup).
