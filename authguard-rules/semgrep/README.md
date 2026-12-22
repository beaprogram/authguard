# authguard-rules/semgrep

Custom Semgrep rules AG-SEM-01 to AG-SEM-05; the catalog is in [../README.md](../README.md). Each `<rule>.yaml` has a `<rule>.java` test file whose `// ruleid:` and `// ok:` comments say where the rule must and must not fire.

```sh
make rules-test                                   # semgrep --test on this folder (pinned image, offline)
scripts/semgrep.sh scan --config authguard-rules/semgrep --metrics=off app/src/main
```

`scripts/semgrep.sh` runs the image pinned in `images.env` with `--network none`, metrics off and the version check off, on the current directory.
