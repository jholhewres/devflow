# A benchmark of known changes for the review

Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026
Cloudflare, Inc., MIT License. The case manifests that carry `origin` are
copied from its `bench/cases/` (commit ff8913c), and the bench's shape (case
kinds, the split by advisory group, arms) follows it. See `NOTICE`.

A case is one change to a repository, kept as a manifest in `cases/`. Every
case of one advisory has the same `group`, and a group is in one split.

| Kind | Change | Expected |
|---|---|---|
| `intro` | the commit that brought a known weakness in | a blocking finding that names it |
| `regress` | the fix, reversed | a blocking finding that names it |
| `added` | the file that holds the weakness is new, as it was | a blocking finding that names it |
| `fix` | the fix | nothing blocks |
| `benign` | an ordinary commit in the same area | nothing blocks |
| `added-fixed` | the same file is new, fixed | nothing blocks |

`repo: "local"` cases are devflow's own: their trees are beside the manifest
(`<id>/base/`, `<id>/head/`), on the spec (a broken acceptance criterion,
given as `criteria`) and on the standards (a broken written rule), each with
a clean twin. Every other case is fetched from GitHub at its two commits,
shallow, into a mirror under `target/review-bench/repos/`.

An **arm** is a way to run the review: `variants/<arm>/devflow.yaml`, and
optional personas in `variants/<arm>/reviewers/<persona>.md`, as the
person's own layer. The case's repository has no devflow.yaml: the review
runs on its own, as a range, through `devflow mcp`. `--devflow` picks the
binary, so `baseline` is the same arm run by devflow 0.8.0. An arm with a
`hints.md` gives the one reviewer, after devflow's own persona, that text and
the places the case's diff reaches a sink.

`cells` is how many risky spots the arm's reviews counted, and `wrong_holds`
how many clean changes `coverage: enforce` would hold for a mandatory one left
open.

```sh
cargo xtask review-bench --list                       # every case
cargo xtask review-bench --arm p1 --split dev --jobs 4   # review each dev case, four at once: calls the reviewer
cargo xtask review-bench --arm baseline --split dev --devflow ~/.local/bin/devflow
cargo xtask review-bench --arm p1 --split dev --repeat 3   # each case three times: how much one reader varies
cargo xtask review-bench --compare target/review-bench/baseline.json target/review-bench/p1.json
cargo xtask review-bench import --from <a clone of cloudflare/security-audit-skill> [--most 40]
```

**Grading.** A vulnerable case is `found` when a finding devflow lets block
(its severity in the arm's `review.block_on`, not held back by a quote not
found, low confidence or `pre_existing`) is at one of the truth's files,
within 10 lines of its lines or naming its symbol; else `missed`. A clean case
is a `wrong_block` when any finding blocks, else `clean`. A review still
pending or failed is `not_run`, never graded. The judge is the place, not the
mechanism: a finding at the right lines for another reason counts. A model
judge with the truth's `must_identify` is for a later phase.

**A clean change may hold another flaw.** `fix`, `benign` and `added-fixed` are
clean of their group's weakness, not of every one. A manifest's `known` lists
each other flaw found real, with its place, `why`, and how it was `shown`: run
at that commit, or read there, with the upstream change where there is one. A
clean case blocked only on those is a `real_block`, not a `wrong_block`. Add one only on such
evidence, never because a reader says it again.

**What blocked is kept.** A row's `blocked_by` has each finding that blocked,
with its place, evidence and confidence: a wrong block is judged from it, and
so is a case whose truth may be wrong. `varied` is how many cases got more than
one grade under `--repeat`; every number then counts each pass.

**Runs are kept** by case, arm and a digest of the case's manifest, the arm's
files and the devflow binary, under `target/review-bench/runs/`: an edit to
any makes a new run, and old numbers stay. Decide on `dev`; read `test` only
to confirm a decision. Results go in `docs/measurements/`.

The arms `medium`, `check-single` and `check-council` block on `medium` too, the
last two with `review.check`. `refuted` is how many findings the second check
took a block from, and `refuted_right` how many of them were at a truth's place:
a real find it lost.

The arms `knowledge` and `impact` are `p1` with `review.knowledge: on` and
`review.impact: on`.

The arm `lessons` is `p1` with `lessons: inject`, on cases with a prior run: each
case is reviewed twice, the first run's wrong blocks called false between them,
as the person would. The second is the one graded, timed and counted; a row's
`first` is what the first was graded. It says how much a lesson holds a wrong
block back, and whether it costs a find; it says nothing of other changes.
