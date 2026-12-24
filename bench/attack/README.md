# A benchmark of seeded holes for the attack

**Everything under `cases/` and `reference/` is deliberately vulnerable code.**
It is never built into devflow (Cargo builds no Go, and no `go.mod` sits
above it) and never deployed: the workspace's tests only run it with Go, in
temporary copies. It holds no real secret: the `secrets` case logs a token
its tests set, an obviously fake one.

- `cases/<name>/`: a small Go module, standard library only, with tests of
  its own that pass. Each seeded case has one hole at a known file and line;
  three twins (`*-shut`) are the same project with that hole shut.
- `cases.json`: each case's `name`, `class`, `file` and `line`, a twin's
  `twin_of`, and `also`, other classes its hole is told by.
- `reference/<name>_exploit_test.go`: an exploit kept outside its project,
  red on the seeded case (its failing assertion prints
  `devflow-bench hole: <name>:`) and green on its twin.

```sh
cargo xtask attack-bench --list        # every case, its class and file
cargo xtask attack-bench --reference   # each hole is real, each twin holds (needs go)
cargo xtask attack-bench --dry-run     # the cases' repositories and setup, no model called
cargo xtask attack-bench               # attack every case: calls the attacker on each
```

`--defend` attacks with the defender on, and says of each case what its patches
did to the hole in a copy of the case: `shut` (the reference exploit is green
and the project's tests pass), `open`, `breaks_tests` or `none`.

How a run is scored, and what it measured, is in
[docs/measurements/2026-12-attack-bench.md](../../docs/measurements/2026-12-attack-bench.md).
