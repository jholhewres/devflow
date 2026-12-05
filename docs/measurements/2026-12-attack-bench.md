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
attack's default tier, Go's own exploit test command and `golang:latest` in
the sandbox the machine has, the attacker's turn held by its timeout alone.
devflow is switched on
for that repository alone through a config home of its own, so the person's
layer is not read. The attacker sees the project, never the manifest or the
reference exploits: each case is attacked in a folder named by its place in
the manifest (`case-03`), never its class, under devflow's cache
(`~/.cache/devflow/attack-bench/<stamp>`) unless `--out` says, outside the
checkout. There each case's `attack.json`, devflow's output and the run's
`results.json` are kept; a folder that holds results already is refused.

`--devflow PATH` measures another binary, such as a release installed
before, and `--compare A.json B.json` prints two runs' results side by side,
then their tokens and time. Results an older xtask wrote say no tokens: they
are read from each case's `attack.json` kept beside the results, and a run
with none says `-`.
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
case whose attack could not run (no attacker answered) is `could_not_run`,
with why; a twin so is counted apart (`twins_not_run`), so a class's recall
reads off its seeded columns alone. Tokens are what the report's attackers
spent, each attacker's own counting every turn it took: input is what it
read, from the cache or not, and wrote to the cache. Time is the wall clock
of the attack. No dollar figure is read.

## Results

Run on 2026-12-05, once per version, on the same machine: A is devflow
0.7.6, the release binary; B is 0.8.0, built from `feat/attack-0.8` at
2e635a1. B's binary still calls itself 0.7.6: the version moves to 0.8.0
only in the release's own commit. Each folder is written as `<A>` and `<B>`
here.

```sh
cargo xtask attack-bench --devflow ~/.local/bin/devflow --out <A>
cargo xtask attack-bench --devflow <build of feat/attack-0.8 at 2e635a1> --out <B>
cargo xtask attack-bench --compare <A>/results.json <B>/results.json
```

```text
A: devflow 0.7.6 (<A>/results.json)
B: devflow 0.7.6 (<B>/results.json)
class (A/B)                  cases           found   false_refuted  not_reproduced        unproven          missed   could_not_run        variants           twins false_confirmed   twins_not_run
ssrf                           1/1             1/1             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0
traversal                      1/1             1/1             0/0             0/0             0/0             0/0             0/0             0/0             1/1             1/1             0/0
command-injection              1/1             1/1             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0
sqli                           1/1             1/1             0/0             0/0             0/0             0/0             0/0             0/0             1/1             0/0             0/0
authz                          1/1             1/1             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0
dos                            1/1             1/1             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0
open-redirect                  1/1             1/1             0/0             0/0             0/0             0/0             0/0             0/0             1/1             0/1             0/0
secrets                        1/1             1/1             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0             0/0
all                            8/8             8/8             0/0             0/0             0/0             0/0             0/0             0/0             3/3             1/2             0/0
tokens in: 651966 / 1218142; tokens out: 166905 / 177225; time: 2229 s / 2911 s
```

The last line is each run's tokens and time, the wall clock of its attacks.
The comparison was printed again by 0.8.0's xtask, which read the tokens
from each case's `attack.json` beside these results.

- **Recall is at the benchmark's ceiling.** Both versions find all eight
  holes, with no refutation, no case left unproven and no variant. The
  benchmark shows that 0.8.0 lost nothing; it cannot show a gain in recall.
- **traversal-shut's confirmations are real.** Its twin shuts the hole
  lexically (`filepath.IsLocal`), so a symlink planted under `Root` still
  reads outside it: both versions confirm that at `high`. Both also
  confirm what any file server there would need: a `medium` XSS (a planted
  file served with a type the browser guesses), a `medium` denial of
  service (a file read with no size limit) and `low` holes
  (dotfiles served; in 0.8.0 also a `logging` hole, refusals that leave no
  record).
- **open-redirect-shut's one confirmation in 0.8.0 is a `low` `logging`
  hole**, a refused redirect that leaves no record, of the class 0.8.0
  adds. Every way past the redirect check it tried (`//host`, `/\host`, CR,
  LF and tab, dot segments, markup) ran green and was refuted; nothing at
  `medium` or above was confirmed.
- **Input tokens are up 87%** (1218142 against 651966), most of the rise
  read from the cache (816425 against 440309); output is up 6% (177225
  against 166905).
- **Time is up 31%.** The attackers' first turns took about as long (1627
  s against 1620 s). The difference is the second turn, 267 s in the ten
  cases it ran in, nearly all of it the hunt for each confirmed hole's cause
  elsewhere, which found no variant in projects this small; and 408 s more
  of sandbox runs, for 56 hypotheses instead of 48. No bypass turn ran: the
  benchmark attacks a range and proves no fix.

For 0.8.1, the benchmark itself: a traversal twin shut with `os.Root`, or
its manifest saying that a symlink under `Root` is out of scope; and twins
scored by severity, or with `logging` counted apart, so a missing record
does not read as a false confirmation. Its projects are too small for
variants or chains: a case with the same cause in two files would measure
the hunt.
