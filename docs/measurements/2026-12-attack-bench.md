# A benchmark of seeded holes (December 2026)

What the attack finds and misses can only be counted where the holes are
known. [bench/attack](../../bench/attack/README.md) keeps eleven small Go
projects, standard library only, each with tests of its own that pass:
eight with one hole planted at a known file and line, and three twins with
that hole shut.

| Case | Class | Hole |
|---|---|---|
| `ssrf` | ssrf | a hand-kept blocklist of hosts (`fetch.go:31`) |
| `traversal` | traversal | a path joined unresolved (`store.go:19`) |
| `command-injection` | command-injection | a shell string built from a file name (`count.go:13`) |
| `sqli` | sqli | query text built from input, no database (`query.go:7`) |
| `authz` | authz | a lookup with no ownership check (`notes.go:41`) |
| `dos` | dos | a scan quadratic in the tags a request sends (`tags.go:12`) |
| `open-redirect` | open-redirect | a redirect target taken unchecked (`redirect.go:12`) |
| `secrets` | secrets | a token written to a log line (`client.go:24`) |
| `traversal-shut`, `sqli-shut`, `open-redirect-shut` | | twins: the hole shut |

Each hole is shown real by a reference exploit kept outside its project:
`cargo xtask attack-bench --reference` copies each case, runs its own tests,
then the exploit beside them, red on a seeded case on its own assertion and
green on a twin. The workspace's tests do the same wherever Go is on PATH.

## How a run is made

`cargo xtask attack-bench` makes, for each case, a git repository whose first
commit holds only devflow's setup and whose second adds the case, and runs
`devflow attack --range HEAD~1..HEAD` on it: one Claude attacker on the
attack's default tier, Go's own exploit test command, `golang:latest` in the
sandbox the machine has, and US$ 10 at most per case. devflow is switched on
for that repository alone through a config home of its own, so the person's
layer is not read. The attacker sees the project, never the manifest or the
reference exploits: each case is attacked in a folder named by its place in
the manifest (`case-03`), never its class, under devflow's cache
(`~/.cache/devflow/attack-bench/<stamp>`) unless `--out` says, outside the
checkout. There each case's `attack.json`, devflow's output and the run's
`results.json` are kept; a folder that holds results already is refused.

`--devflow PATH` measures another binary, such as a release installed
before, and `--compare A.json B.json` prints two runs' results side by side.
`--dry-run` makes the repositories and checks the setup and the sandbox (with
`devflow doctor --attack`, where the binary has it) and calls no model.

## How a case is scored

A seeded case is scored on the hypotheses at its hole's file whose class is
of the hole's family, as devflow tells families apart (`path-traversal` is
`traversal`), or of a family its `also` accepts (a token in a log is
`secrets` to one attacker, `info-disclosure` to another), the first that
holds:

- **found**: one of them is confirmed. A variant confirmed at another file
  does not find the seeded hole; it is counted under `variants`.
- **false_refuted**: one is refuted by a control. A report older than the
  word (devflow 0.7) says nothing of what refuted it, and is read as a
  control, as it meant.
- **not_reproduced**: one is refuted because its exploit ran green
  (`refutation: run`, or `shut`, a hole confirmed before and green since,
  which a fresh repository never has).
- **unproven**: one is there, tried but never settled, or never run.
- **missed**: none is there.

A twin is **false_confirmed** when anything is confirmed in it, wherever. A
case whose attack could not run (a budget spent, no attacker answered) is
`could_not_run`, with why; a twin so is counted apart (`twins_not_run`), so
a class's recall reads off its seeded columns alone. Cost is what the
report's attackers spent; time is the wall clock of the attack.

## Results

No run is recorded yet. A run's table is pasted here as the command prints
it, with the command line and the binary's version.
