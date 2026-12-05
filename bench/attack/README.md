# A benchmark of seeded holes for the attack

**Everything under `cases/` and `reference/` is deliberately vulnerable code.**
It is never compiled by the workspace (Cargo builds no Go, and no `go.mod`
sits above it), never deployed, and holds no real secret: the `secrets` case
logs a token its tests set, an obviously fake one.

- `cases/<name>/`: a small Go module, standard library only, with tests of
  its own that pass. Each seeded case has one hole at a known file and line;
  three twins (`*-shut`) are the same project with that hole shut.
- `cases.json`: each case's `name`, `class`, `file` and `line`, and a twin's
  `twin_of`.
- `reference/<name>_exploit_test.go`: an exploit kept outside its project,
  red on the seeded case (its failing assertion prints
  `devflow-bench hole: <name>:`) and green on its twin.

```sh
cargo xtask attack-bench --list        # every case, its class and file
cargo xtask attack-bench --reference   # each hole is real, each twin holds (needs go)
cargo xtask attack-bench --dry-run     # the cases' repositories and setup, no model called
cargo xtask attack-bench               # attack every case: costs money
```

How a run is scored, and what it measured, is in
[docs/measurements/2026-12-attack-bench.md](../../docs/measurements/2026-12-attack-bench.md).
