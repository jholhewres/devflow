# devflow review and attack: lean, sharper, measured

**Status:** proposal and execution plan, version 3 (2026-12-20).
**Base:** `jholhewres/devflow` 0.8.0, commit 936b937.
**For:** planning the work, then one Claude Code session per phase.

**Goal in one line:** catch more real holes and fewer false ones **without
making a review slower, costlier or noisier for the person**. Code checks
first; measure before turning anything on; ask a model for more only where
its answer would hold the item.

Contents

1. How to run this plan with Claude Code
2. Goals, non-goals, success measures
3. What 0.8.0 does today (the facts this plan relies on)
4. The lightness budget
5. Prior art, and what may be copied
6. Roadmap: phases, dependencies, releases
7. Phases 0 to 10, each with tasks, tests, done and rollback
8. Config added, in one place
9. Schemas changed, in one place
10. Measurement plan
11. Risks
12. Decisions for the maintainer

---

## 1. How to run this plan with Claude Code

### 1.1 First session

Open Claude Code at the repository root and send:

> Read `AGENTS.md`, `CONTRIBUTING.md`, `docs/plan.md`, `docs/security.md` and
> `docs/proposals/review-attack-0.9.md` (this file). Implement **phase 0
> only**. First check each statement under "Today" for phase 0 against the
> code, and stop to ask me if one does not hold. Respect section 4 (the
> lightness budget). Follow the repository's rules: tests call the rule;
> integration tests are named for the behaviour they pin; every path is
> checked against the root; every external size has a ceiling; no command or
> flag that does nothing. Run `make fmt` and `make check`. Do not commit.
> At the end, list what you changed, the tests you added, and anything in
> this plan that turned out wrong.

Put this file in the repository first, as
`docs/proposals/review-attack-0.9.md`, so each session reads the same text.

### 1.2 Every later session

> Continue `docs/proposals/review-attack-0.9.md` with **phase N**. Phases
> before N are merged. Check the phase's "Today" against the code, then do its
> task list in order. Keep its default modes. Add every test the phase names.
> Update the docs the phase lists. Run `make check` and, where the phase asks,
> the benches. Do not commit.

### 1.3 Ground rules for every phase

- **Ideas only from AGPL projects.** artex (github.com/baarai/artex) and
  OpenHack (github.com/openhackai/OpenHack) are AGPL-3.0. Read for the idea;
  never copy code, prompts, schemas or data.
- **Text from Cloudflare's skill may be adapted** (MIT, see 5.2): keep the
  notice in `NOTICE`, and mark every adapted file with its origin.
- **The gate stays deterministic.** A model proposes; only a run, a file at
  HEAD or the person decides.
- **Shadow first** for any new hold that depends on a model or on coverage:
  `off`, `shadow` (computed, reported, holds nothing), `enforce`. Code-only
  checks that cannot misfire on a correct change may ship on.
- **The person's settings stay the person's.** Waivers, adoptions and
  confirmations are terminal commands with a confirmation, or the person's
  reply to one MCP elicitation.
- **No dollar figures.** Time, tokens and outcome only (AGENTS.md).
- **One phase, one pull request.** Each ends with `docs/plan.md` (a section
  for the release it lands in), `docs/security.md`,
  `docs/configuration.md`, the skills regenerated with
  `cargo xtask plugin-sync`, and its tests green.

---

## 2. Goals, non-goals, success measures

**Goals**

1. A confirmation means something: no hollow exploit, no invented quote, no
   proven hole rated low.
2. Fewer wrong blocks, without losing real ones.
3. Know what was looked at, not only what was found.
4. Learn from each run, with the person deciding what sticks.
5. Stay light: a safe change stays quick and quiet.

**Non-goals**

- A full repository audit per item (that stays `devflow attack --surface`).
- Running target code outside the sandbox.
- Any setting that lets a model hold or release an item on its own.
- Dashboards, hosted services, telemetry.

**Success measures** (on the review and attack benches, phase 2):

| Measure | Target for a feature to become a default |
|---|---|
| Real holes found (vulnerable cases) | not lower than the baseline |
| Wrong blocks (clean cases) | lower, or not higher |
| Median tokens per review | at most +20% over 0.8.0 |
| Median wall time per review | at most +20% over 0.8.0 |
| Questions to the person per item | at most one per kind |

---

## 3. What 0.8.0 does today

Each phase repeats the facts it needs under "Today"; a session checks them
before changing code. The ones this plan leans on:

| Fact | Where |
|---|---|
| Findings must carry `file`, `line`, `severity`, `axis`, `title`, `description`, `evidence`, … | `findings::REQUIRED`, `flow/schemas/devflow-findings.schema.json` |
| `evidence` is "the quoted line, the rule with its path, or the output"; personas ask the reader to check it; the engine does not | `flow/skills/devflow-review/SKILL.md`, `flow/personas/*.md`, `findings.rs` |
| A finding without a PoC is capped; a PoC that only searches is not one | `findings::ceiling`, `findings::only_searches` |
| No floor raises a severity | (absent) |
| Findings have no `confidence` and no attribution to the change | schema |
| Readers run headless on the person's CLIs, read only, from the packet | `review.rs`, `docs/security.md` |
| Small diffs with no sink go to `devflow-all` alone | `review.scale`, `scale::sink_in`, `scale::sink_of` |
| Consolidation by title, by a model pass, or by the Jev | `findings::alike`, `findings::agent_prompt`, `review.consolidate` |
| An exploit confirms when its run is red and prints its `fails_with` | `attack.rs`, `flow/skills/devflow-attack/SKILL.md` |
| Refutation by run requires a named control file at HEAD (`control_at`) | `attack.rs` |
| Open holes rerun; refuted hypotheses not retried while files are unchanged | `attack.rs`, `lineage.rs` |
| `--promote` copies an exploit into the repository | `crates/mcp/src/attack_cli.rs` |
| `stages.attack.run`: `off`, `sensitive`, `per-item`, `release` | `config.rs` |
| Team layers are pinned; the project's own file is read from the checkout | `layers.rs`, `config.rs` |
| Threat model at `<folder>/threat-model.md`, at most 64 KB, written by attack proposals | `attack::threat_model_path` |
| Overlays at `<folder>/reviewers/<persona>.overlay.md`, framed so they cannot drop rules | `review::effective_persona`, `review::OVERLAID` |
| `missed_by_review` and an overlay suggestion in `devflow status --attack` | `attack_metrics.rs` |
| An attack bench exists (`cargo xtask attack-bench`, `--compare`) | `xtask/src/bench.rs`, `bench/attack/` |

---

## 4. The lightness budget

Every phase is held to this; the benches measure it.

### 4.1 Escalation ladder

Each step runs only when the one before leaves something that could hold the
item.

| Step | Cost | Runs when |
|---|---|---|
| 1. Code checks: quote, floors, ceilings, attribution, control, fingerprint, sinks | none | always |
| 2. One reader (`devflow-all`) | 1 model call | small diff, no sink (today's `review.scale`) |
| 3. Readers per axis | up to 3 calls | otherwise (today) |
| 4. Second check of blocking findings (phase 6) | 1 call for all of them | `block_on` includes `medium`, and a blocking finding has confidence below `high` |
| 5. Attack | attackers and sandbox runs | `stages.attack.run` says it is due (today) |
| 6. Control run of an exploit | 1 sandbox run, no model | only after the exploit ran red with its `fails_with` |
| 7. Defender (phase 9) | 1 call | only a sandbox-confirmed hole at `block_on` |

### 4.2 Caps

| What | Cap |
|---|---|
| Findings sent to the second check | 10 per review, most severe first |
| Mandatory coverage cells per item | 60 (200 in all) |
| Pivots / falsified claims per answer | 5 / 3 |
| Knowledge text per packet (phase 7) | 6 KB of companion classes + 1 framework section + 2 KB of owner context |
| Lessons injected (phase 10) | 8, at most 1,800 characters |
| Impact radius (phase 8) | 40 entries |

Past a cap, the report says what was left out.

### 4.3 The person's attention

- At most one question per item per kind: one settings confirmation, one list
  of stalled cells, one promote warning.
- Reports show the top 5 by severity, then counts.
- No feature asks the person anything in its default mode, except phase 0
  when a change loosens the review.

### 4.4 Evidence from Cloudflare's measurements that shaped this budget

From `skills/security-audit/DIFF-REVIEW.md` and `bench/README.md` in
github.com/cloudflare/security-audit-skill (read 2026-12-20):

- One bounded pass per change; **do not add a second reviewer pass to find
  more**.
- The optional second check removed about a fifth to a quarter of wrong
  blocks and about a tenth of correct ones; they use it **only when blocking
  on `medium`**, not when blocking on `high`, and **never for a finding of
  confidence `high`**.
- Pattern signals and "lenses" in the packet **showed no effect** on their
  bench and were removed; companion class text and framework defaults chosen
  by the changed files were kept.
- A threat model **generated** by an agent made the packet larger without
  changing what was found; the entries only owners know (`Wanted`,
  `Not wanted`, `Validation`) did.

Treat these as priors to confirm on devflow's own bench, not as facts about
devflow.

---

## 5. Prior art, and what may be copied

### 5.1 Ideas by source

| Idea | Source (path in that repository) | Phase |
|---|---|---|
| Config, threat model and owner context read from the base, so a change cannot switch off its own review | Cloudflare `skills/security-audit/DIFF-REVIEW.md`; artex `docs/ai-pr-review-technology.md` | 0 |
| Verbatim evidence checked at the cited lines; unique relocation | OpenHack `src/harnesses/code-scanning/scanner.ts` | 1 |
| A finding at a location that does not exist does not block | Cloudflare `diff-review/gate.cjs` | 1 |
| Severity floors in code, only raising | OpenHack `src/harnesses/pentest/engine/src/ph4/severity.py` | 1 |
| Attribution: `introduced`, `reopened`, `exposed`; confidence, with low confidence not blocking | Cloudflare `diff-review/review-schema.json`, `gate.cjs` | 1 |
| Control run: the nearest legitimate request must not show the effect | OpenHack `ph4/poc.py` | 1 |
| Warnings on a model-written script before keeping it | OpenHack `scanner.ts` (`pocWarnings`) | 1 |
| Narrow dedupe: same flaw, same sink | OpenHack `ph4/dedupe.py` | 1 |
| A partial or malformed review is never read as a pass | Cloudflare `gate.cjs` (exit 2 and 4) | 1 |
| Bench cases per advisory: `intro`, `regress`, `added` (expect a finding), `fix`, `benign`, `added-fixed` (expect none); dev/test split by group; arms and variants | Cloudflare `bench/` | 2 |
| Ablation: each feature a named variant, kept only if it scores better | OpenHack `ph4/variants.py`; Cloudflare `bench/variants/` | 2 |
| Coverage frontier: surface × class × actor, states, cap | artex `db/coverage_frontier.go` | 3 |
| Coverage from what was actually done | OpenHack `ph4/coverage.py`; artex `agent/coverage_ledger.go` | 3, 4 |
| `not_reviewed`: what the reader did not read, said out loud | Cloudflare `diff-review/review-schema.json` | 4 |
| Debrief: falsified claims, pivots | artex `agent/debrief.go` | 4 |
| Stagnation | artex `db/migrations/0042_frontier_stagnation.sql` | 5 |
| Second check: `confirmed`, `refuted` (with file:line), `unclear`; fails closed; only removes blocks | Cloudflare `diff-review/verify.md`, `gate.cjs` | 6 |
| Advocate, skeptic and judge (a variant to measure) | OpenHack `scanner.ts` (`confirmationGap`) | 6 |
| Companion class text and framework defaults chosen by changed files, capped | Cloudflare `ATTACK-CLASSES.md`, `*-AND-*.md`, `FRAMEWORK-DEFAULTS.md`, `UNIT-REVIEW.md` ("Companion sections") | 7 |
| Threat model with `Wanted`, `Not wanted`, `Validation`, surfaces with `paths:` | Cloudflare `THREAT-MODEL.md` | 7 |
| Static import graph as leads, not proof | OpenHack `code-scanning/source-graph.ts` | 8 |
| Evidence-gated lessons; adoption by benchmark and the owner | artex `docs/rsi-lessons.md`, `RSI.md` | 10 |

### 5.2 Licences

| Project | Licence | May copy text or data? |
|---|---|---|
| cloudflare/security-audit-skill | MIT | Yes, with the copyright and permission notice. Add to `NOTICE`: "Portions adapted from cloudflare/security-audit-skill, Copyright (c) 2025-2026 Cloudflare, Inc., MIT License", and put the same line at the top of each adapted file. |
| openhackai/OpenHack | AGPL-3.0-only (v2.0.0 and earlier were MIT) | No. Ideas only. |
| baarai/artex | AGPL-3.0 | No. Ideas only. |

Bench cases from Cloudflare are manifests (repository, commits, advisory,
truth text): importing them is copying data under MIT, so the notice applies
to `bench/review/cases/` too.

---

## 6. Roadmap

### 6.1 Phases

| # | Phase | Needs | Size | Default when it lands | Kill switch |
|---|---|---|---|---|---|
| 0 | Settings read at BASE; ask only when a change loosens the review | — | S | on | none needed (reads what was there) |
| 1 | Code checks: quote, floors, attribution and confidence, control, promote warning, narrow fingerprint, partial review | 0 | M | on (control `required` for new attacks) | `stages.attack.control: off`; the rest cannot misfire |
| 2 | Review bench and ablation harness | 1 | M | — | — |
| 3 | Coverage model (cells) | 2 | M | `shadow` | `review.coverage: off` |
| 4 | Short coverage, `not_reviewed` and debrief in answers | 3 | S | `shadow` | follows 3 |
| 5 | Gate holds on coverage; stalled cells | 4 | S | `shadow` (enforce opt-in) | `*.coverage: shadow` |
| 6 | Second check of blocking findings | 2 | M | `off` | `review.check: off` |
| 7 | Knowledge packs (companion classes, framework defaults, owner threat model sections) | 2 | M | `off` until the bench says | `review.knowledge: off` |
| 8 | Code map and impact radius (patterns first) | 2 | M | on if the bench says | `review.impact: off` |
| 9 | Defender (blue) | 1 | M | `off` | `stages.attack.defender: off` |
| 10 | Lessons (purple) | 2 | M | `shadow` | `lessons: off` |

Size: S touches one or two engine modules and their tests; M adds a module,
a schema change or a persona; nothing here is L.

### 6.2 Order and parallel work

```
0 ──► 1 ──► 2 ──┬──► 3 ──► 4 ──► 5
                ├──► 6
                ├──► 7
                ├──► 8
                ├──► 9   (needs 1 only, but measure with 2)
                └──► 10
```

Phase 2 comes early on purpose: every later phase is measured on it before
its default changes. After 2, the branches are independent; take them in the
order the bench numbers say pays most.

### 6.3 Suggested releases

| Release | Phases | Why together |
|---|---|---|
| 0.9.0 | 0, 1, 2 | Deterministic, no new model call, plus the bench to measure the rest |
| 0.10.0 | 3, 4, 5, 6 | Coverage (shadow) and the second check, both measured |
| 0.11.0 | 7, 8 | Better packets, measured |
| 0.12.0 | 9, 10 | Defense and learning, off and shadow by default |

---

## 7. Phases

Each phase lists: Goal, Today (check first), Design, Tasks (in order, with
files), Tests, Docs, Measure, Done when, Rollback, Risks.

### Phase 0: devflow's own settings are read at BASE

**Goal.** A change cannot weaken its own review; tightening asks nothing.

**Today (check first).**
- The review, the attack and the gate read `devflow.yaml`, persona overlays
  (`review::effective_persona`), rubrics and the threat model from the
  checkout (HEAD).
- Team layers are pinned (`layers.rs`, `devflow.lock`); the project's own file
  is not.
- Nothing compares the guarding settings at BASE and HEAD.

**Design.**
- **Guarding settings** are read at the item's BASE for its review, attack and
  gate: `review.block_on`, `review.reviewers`, `review.scale`,
  `review.verify`, `stages.attack.*`, `security.*`, persona overlays, rubrics,
  the threat model, and (phase 7) `<folder>/context.md`. Everything else is
  read as today.
- `weakens(base, head) -> Vec<String>` names what a change loosens:
  - a severity removed from `block_on`;
  - a reviewer or axis removed from `review.reviewers`;
  - `review.scale` turned on, or its "small" made larger;
  - `stages.attack.run` changed to anything but `per-item` (confirm the order
    of `off`, `sensitive`, `per-item`, `release` in `config.rs` and write it
    down in the function's doc comment);
  - `feedback`, `bypass`, `control` (phase 1) switched off;
  - a line removed from an overlay, a rubric, or the threat model's `Wanted`
    or `Validation` sections; a line added to `Not wanted`.
  Adding elsewhere is never weakening.
- When `weakens` is not empty the gate holds with: "the change loosens
  devflow's review (<what>): confirm with `devflow config confirm <item>` on
  a terminal". The confirmation is kept in the run folder with a hash of the
  changed files; a later change to those files asks again.
- When `weakens` is empty, the change passes silently and its settings apply
  from the next item.
- No devflow settings at BASE (devflow is being switched on): nothing asked.

**Tasks.**
1. `config.rs`: a `guarding(root, rev)` reader that loads the guarding fields
   from a git revision (through the existing git module, `crates/engine/src/git/`),
   with the same ceilings as today's reads.
2. New `crates/engine/src/weakens.rs` (pure): `weakens(base, head)` over the
   parsed settings and the text of overlays, rubrics and the threat model.
3. `review.rs`, `attack.rs`: take guarding settings from BASE.
4. `gate.rs`: the new missing line, and its clearing by a confirmation whose
   hash matches.
5. `crates/mcp/src/`: `devflow config confirm <item>`, terminal only, with the
   usual confirmation prompt; record who (git config name) and when.
6. Skills and personas: one line saying settings come from BASE.

**Tests.**
- Unit (`weakens_tests.rs`): each bullet of the design, one test each, plus
  "adding a reviewer is not weakening", "adding to Wanted is not weakening".
- Integration:
  - `a_change_that_lowers_block_on_is_reviewed_with_the_base_setting.rs`
  - `a_change_that_loosens_the_review_holds_until_the_person_confirms.rs`
  - `a_change_that_only_tightens_the_review_asks_nothing.rs`
  - `a_confirmation_stands_only_while_the_settings_are_unchanged.rs`
  - `switching_devflow_on_asks_no_confirmation.rs`

**Docs.** `docs/security.md` (new section "A change cannot loosen its own
review"), `docs/configuration.md` (which settings are read at BASE).

**Measure.** None needed (no model call).

**Done when.** All tests green; `make check` passes; a manual run on a branch
that lowers `block_on` shows the hold and clears after the confirmation.

**Rollback.** Revert the PR; nothing persistent changes except confirmation
files in run folders, which older versions ignore.

**Risks.** An overlay rewritten for clarity counts as weakening (decision
12.1).

---

### Phase 1: code checks before any model

**Goal.** Make "confirmed" and "blocking" mean something, at no model cost.

**Today (check first).** Findings' `evidence` is not checked against the
file; no severity floor; no `confidence` or attribution field; an exploit
confirms on red plus its `fails_with`; `--promote` copies without looking;
consolidation can merge by similar title.

**Design, in seven parts.**

**1a. The quote must be there.** When `evidence` names `path:line` and quotes
code in backticks, read the file at HEAD and look for the quote (each line
trimmed) in lines `line-2`..`line+2`. If absent but present exactly once
elsewhere in the same file, move the finding there and say so. Otherwise mark
`quote: "not_found"`: shown, holds nothing. A file or line that does not exist
at HEAD: same. Evidence that is a rule path or a run's output is not checked.
Caps: 160 quoted lines; reads under the existing ceilings.

**1b. Severity floors.** New `crates/engine/src/severity.rs` with a table from
devflow's classes and causes (the lists in `attack::ASK`) to a minimum:

| Class / cause | Floor |
|---|---|
| `command-injection`, `ssti`, code-reaching `deserialization`, `authn` bypass | `critical` |
| `sqli`, `nosqli`, `traversal`, `ssrf`, `xxe`, `authz`, `mass-assignment`, `upload` | `high` |

A floor applies only to a sandbox-confirmed hypothesis or a finding with a
verified exploit (`findings::verified_on`), after ceilings, and only raises.
The report says "raised to high: sqli floor".

**1c. Attribution and confidence.** The finding gains:
- `change`: `introduced` | `reopened` | `exposed` | `pre_existing`. Only the
  first three can block. `pre_existing` goes to follow-up (`Left`), like a
  variant outside the diff. Missing → `introduced` (as Cloudflare's gate
  does), and the engine checks: `introduced` or `reopened` needs the cited
  file to be in the diff; otherwise it is read as `exposed` and must name, in
  its `path`, a changed line that exposes it, or it is read as
  `pre_existing`.
- `confidence`: `high` | `medium` | `low`. A `low` finding never blocks; it is
  shown. Missing → `medium`.

**1d. Every exploit has a control.** The exploit object gains
`control: { "test": "<name of a test in the same file>" }`: the same path with
a benign input, or the rightful owner, which **passes** at HEAD. The engine
runs the control only when the exploit ran red with its `fails_with`. A red
control, a control that does not run, or no control at all: the hypothesis
stays `tried` with `unproven: control`. At `prove`, both must be green. The
skill gets one control example per framework devflow runs (JUnit, Vitest,
Jest, cargo, Go). `stages.attack.control: required | off`, `required` by
default for attacks started after the upgrade; an open hole from 0.8.0 keeps
its confirmation until proved.

**1e. Look before keeping an exploit.** `devflow attack --promote` scans the
exploit for hosts that are not documentation or `.test` addresses (the same
neutral-input rules the attack skill already gives) and for risky commands
(pipe to a shell, `eval`, decode-and-run, `rm -r`, `sudo`, `chmod +x`), and
shows them before its confirmation. Pure function.

**1f. Narrow fingerprint.** Within an axis, findings that share class or rule,
file, and the quoted line (after 1a) are one finding before
`review.consolidate` runs; consolidate judges only what is left. Never merge
two findings because they share a cause or root.

**1g. A partial or broken review is never a pass.** Check what 0.8.0 does when
a reader's answer is malformed or a reader did not run (`review::pending`),
and when the packet left changed lines out. The rule: malformed or missing →
the axis is `pending`, never "no findings"; lines left out → the comment says
"incomplete" and names them, and the gate holds unless the person passes
`--allow-partial` on a terminal. If 0.8.0 already does all of this, write the
tests that pin it and change nothing.

**Tasks.**
1. `findings.rs`: `quote_check(finding, root) -> QuoteCheck` and relocation;
   wire into `merged` before grouping (1a, 1f).
2. `severity.rs` (new) with the floor table and `floor_for`; call after
   `ceiling` in `findings::weighed` and in the attack's confirmation (1b).
3. Schema `devflow-findings.schema.json`: `change`, `confidence`, `quote`;
   `findings::blocks` honours them (1c).
4. `attack.rs`: `control` in the exploit object; `read_answer` keeps it; the
   control run after a red exploit; `prove` runs both (1d). Prompts:
   `attack::ASK`, `ASK_AGAIN`, `ASK_BYPASS`; skill text.
5. `crates/mcp/src/attack_cli.rs`: the promote scan and warning (1e).
6. Personas and the review skill: ask for `change` and `confidence`; say a
   quote must be verbatim.
7. 1g: tests first; change only what fails.

**Tests.**
- Unit: quote found, moved, not found, file missing; floor per row of the
  table; floor never lowers; `low` never blocks; `pre_existing` never blocks;
  `introduced` outside the diff read as `exposed`/`pre_existing`; promote scan
  per pattern; fingerprint merges same line, keeps different lines.
- Integration:
  - `a_finding_whose_quote_is_not_in_the_file_holds_nothing.rs`
  - `a_quote_off_by_a_few_lines_is_moved_to_where_it_is.rs`
  - `a_confirmed_sqli_rated_medium_is_raised_to_high.rs`
  - `a_floor_never_lowers_a_severity.rs`
  - `a_low_confidence_finding_never_blocks.rs`
  - `a_defect_that_was_there_before_the_change_goes_to_follow_up.rs`
  - `an_exploit_whose_control_also_fails_confirms_nothing.rs`
  - `an_exploit_without_a_control_confirms_nothing.rs`
  - `the_control_runs_only_after_a_red_exploit.rs`
  - `promoting_an_exploit_that_names_an_outside_host_warns_first.rs`
  - `two_readers_quoting_the_same_line_for_the_same_rule_are_one_finding.rs`
  - `a_reader_that_did_not_answer_is_pending_never_clean.rs`

**Docs.** `docs/security.md` (what "confirmed" and "blocking" now require),
`docs/configuration.md` (`stages.attack.control`), review and attack skills.

**Measure.** Attack bench before and after: confirmed holes must not drop on
the planted cases; add one case whose exploit "fails" for any input (must not
confirm).

**Done when.** Tests green; attack bench shows the same holes found and the
new hollow-exploit case not confirmed.

**Rollback.** `stages.attack.control: off`; the other parts only remove
blocks that had no evidence.

**Risks.** Attackers that cannot write a control → holes stay `tried`. Watch
the bench rate; the skill's examples are the fix.

---

### Phase 2: the review bench and the ablation harness

**Goal.** Measure every later phase before its default changes.

**Today (check first).** `cargo xtask attack-bench` exists (`xtask/src/bench.rs`,
`bench/attack/`), with `--compare` between two binaries. There is no review
bench.

**Design.**
- `bench/review/cases/`: case manifests in Cloudflare's shape (repository,
  base and head commits, paths removed at base, advisory, kind, `truth`):
  - expect a finding: `intro`, `regress`, `added`;
  - expect none: `fix`, `benign`, `added-fixed`.
- Import a first set from Cloudflare's `bench/cases/` (MIT, notice in
  `NOTICE` and `bench/review/README.md`), filtered to the languages devflow
  runs (Rust, Go, TypeScript/JavaScript, PHP, Python), split `dev`/`test` by
  advisory group as theirs is. Add a few of devflow's own on spec and
  standards (a broken criterion, a broken written rule) with clean twins.
- `cargo xtask review-bench`:
  - `--arm <name>`: a named configuration (a `devflow.yaml` fragment plus an
    optional persona or packet override in `bench/review/variants/<name>/`);
  - runs the review on each case's change, read only, through the same
    headless adapters;
  - grades: a vulnerable case counts as found when a blocking finding names
    the truth's file and mechanism (a model judge with the truth text, cached,
    like theirs; record the judge's answer); a clean case counts as a wrong
    block when any finding blocks;
  - reports per arm: found, missed, wrong blocks, median tokens, median wall
    time, findings per review; and per split.
  - `--compare <arm> <arm>`: the two side by side on the same cases.
- Use `dev` to decide, `test` only to confirm a decision.
- Cache by case, arm and a hash of the files the reviewer sees, so an edit
  makes a new run and old numbers stay.

**Tasks.**
1. `xtask/src/review_bench.rs` (+ tests): case loader, checkout at the case's
   commits (shallow fetch, capped), arm loader, runner, grader, report.
2. Import tool: `cargo xtask review-bench import --from <dir>` reading
   Cloudflare manifests; filters; notice.
3. Arms: `baseline` (0.8.0 behaviour) and `p1` (phase 1 on).
4. `docs/measurements/`: first report.

**Tests.** Unit: manifest parsing, split by group, grading of found / missed
/ wrong block on fixtures with a fake reviewer, cache identity. No test calls
a model.

**Docs.** `bench/review/README.md`, `docs/measurements/<date>-review-bench.md`.

**Done when.** `baseline` and `p1` run on `dev`; the report is in
`docs/measurements/`.

**Rollback.** Bench only; nothing ships to users.

**Risks.** Bench cost: start with a small `dev` set (for example 40 cases),
grow later.

---

### Phase 3: the coverage model, small by design

**Goal.** Know which risky spots of a change were looked at.

**Today (check first).** No coverage record; STRIDE asked in the prompt
only.

**Design.**
- New `crates/engine/src/coverage.rs` (pure) and
  `flow/schemas/devflow-coverage.schema.json`.
- **Cells only where they pay**, seeded by code, never by a model:
  - each changed hunk that adds a line reaching a sink (`scale::sink_in`,
    `scale::sink_of`);
  - each plan item with a boundary or abuse cases (`plan.rs`);
  - each threat-model surface whose `paths:` match a changed file (phase 7
    format), or boundary naming one (today's format).
  Spec and standards are not cells: criteria are already proved row by row
  by the gate.
- Cell fields:

| Field | Meaning |
|---|---|
| `id` | short sha256 of `surface`, `class`, `actor` |
| `surface` | `path@hunk-start`, or `path#symbol` (phase 8) |
| `class` | from the sink kind: command → `command-injection`; query → `sqli`/`nosqli`; path → `traversal`; URL → `ssrf`/`open-redirect`; deserializer → `deserialization`; markup or template → `xss`/`ssti`; cipher or credential → `crypto`/`secrets`; plus `authz` and `authn` on a boundary |
| `actor` | from `security.actors` (role names only, at most 8) for `authz`, `authn`, `mass-assignment` |
| `source` | `diff`, `abuse`, `threat_model`, `impact`, `pivot` |
| `mandatory` | the class can reach a severity in `review.block_on` |
| `state` | `open`, `clean`, `vulnerable`, `not_applicable`, `waived`, `stalled` |
| `evidence`, `reason`, `by`, `rounds` | how it closed, why, who, attacks that left it open |

- **Closing a cell (the rule the tests call):**
  - `vulnerable`: a confirmed hypothesis (with its control) or a blocking
    finding with a verified quote, on that surface and class.
  - `clean`: an exploit for it ran green in the sandbox naming a control file
    at HEAD; or, for review-only items, a reader's entry whose quote passes
    1a and lies in the surface. A citation never cleans an attack cell whose
    class can reach `high`.
  - `not_applicable`: a reason of at least 20 characters.
  - `waived`: only the person (phase 5).
  - anything else: `open`.
- Kept: `coverage.json` per run; open cells carried in the lineage home.
- Reported: one line in the comment (`12 cells: 9 clean, 1 vulnerable,
  2 open`), the open mandatory ones in the attack report.
- **Per-hunk hints are an arm, not a default.** Cloudflare saw no effect from
  pattern signals; add `hints` as a variant in phase 2's harness and keep it
  only if `dev` says so.

**Tasks.** `coverage.rs` + tests; schema; seeding from `scale`, `plan`,
threat model; persistence (`lineage.rs`); report lines (`attack_report.rs`,
review comment); config; the `hints` arm.

**Tests.**
- `a_hunk_that_builds_a_query_seeds_an_sqli_cell.rs`
- `a_hunk_with_no_sink_seeds_no_cell.rs`
- `an_authz_cell_is_seeded_for_each_declared_actor.rs`
- `a_cell_is_clean_only_with_evidence_the_engine_checked.rs`
- `a_citation_never_cleans_an_attack_cell_at_high.rs`
- `the_frontier_stops_at_its_cap_and_says_so.rs`

**Docs.** `docs/security.md` ("Coverage"), `docs/configuration.md`.

**Measure.** Review bench: tokens and time unchanged in `shadow` (no model
change yet); count of cells per case.

**Done when.** Tests green; `shadow` reports coverage on the bench with no
change in found, missed or wrong blocks.

**Rollback.** `review.coverage: off`, `stages.attack.coverage: off`.

---

### Phase 4: short coverage, `not_reviewed` and debrief in the answers

**Goal.** Readers and attackers say what they checked and what they did not.

**Design.** The security reader's and the attackers' answers gain:

```json
"coverage": [ { "cell": "<id>", "outcome": "reported|no_issue_found|not_applicable|needs_follow_up",
                "evidence": "<path:line `quote`>", "reason": "<for not_applicable>" } ],
"not_reviewed": [ "<path or path:lines the reader did not read, and why>" ],
"debrief": { "falsified": [ { "claim": "…", "evidence": "<path:line `quote`>" } ],
             "pivots": [ { "surface": "<path or path#symbol>", "class": "<class>", "why": "<one line>" } ] }
```

- At most 3 `falsified`, 5 `pivots`, 20 `not_reviewed`.
- A cell id the packet did not list is dropped with why (`coverage_dropped`),
  as `chain_dropped` is today.
- Mapping: `reported` → `vulnerable` only through phase 3's rule;
  `no_issue_found` → `clean` only through phase 3's rule; `not_applicable`
  with its reason; else `open`.
- `not_reviewed` is shown in the comment; a changed hunk named there leaves
  its cells `open`.
- A pivot becomes an open, non-mandatory cell of the next attack.
- The attack records, from the exploits it actually ran, the class each cell
  was tried with; the next packet lists the least-tried open cells first.

**Tasks.** Schema; `review::prompt` and the packet's "## Coverage" section
listing cell ids; `attack::ASK`/`ASK_AGAIN` and `read_answer`; mapping in
`coverage.rs`; report.

**Tests.**
- `a_reader_that_says_nothing_of_a_cell_leaves_it_open.rs`
- `a_negative_without_a_quote_at_head_does_not_clean_a_cell.rs`
- `a_hunk_the_reader_did_not_review_leaves_its_cells_open.rs`
- `a_pivot_becomes_an_open_cell_of_the_next_attack.rs`
- `the_least_tried_open_cells_come_first_in_the_next_packet.rs`

**Measure.** Review bench: tokens per review (the answer grows a little;
stay inside the budget).

**Done when.** Tests green; bench inside the budget.

**Rollback.** Follows phase 3's switch.

---

### Phase 5: the gate holds on coverage; stalled cells

**Goal.** In `enforce`, an open mandatory cell holds the item; nothing loops.

**Design.**
- `gate::checked`: in `enforce`, one missing line naming the open mandatory
  cells (10, then "and N more"); in `shadow`, the same under `would_hold`,
  holding nothing.
- `devflow coverage waive <item> <cell> --reason "<text>"`, terminal only,
  with confirmation; lapses when the cell's file changes.
- A cell open after two attacks is `stalled`: named apart, handed to the
  person **once, as one list**; no third try.

**Tests.**
- `an_open_mandatory_cell_holds_the_item_in_enforce.rs`
- `in_shadow_an_open_cell_is_reported_and_holds_nothing.rs`
- `a_waiver_lapses_when_its_file_changes.rs`
- `stalled_cells_are_handed_to_the_person_once_as_one_list.rs`

**Measure.** On the bench in `enforce`: wrong holds on clean cases must stay
zero or near it; if not, the cell rules are too strict.

**Done when.** Tests green; the decision to offer `enforce` is recorded in
`docs/measurements/`.

**Rollback.** `*.coverage: shadow`.

---

### Phase 6: a second check of blocking findings

**Goal.** Remove wrong blocks where they are common, without losing real
ones.

**Today (check first).** `review.verify` (advise/required) asks for exploit
evidence; nothing re-reads a blocking finding.

**Design.**
- `review.check: off | single | council`, `off` by default.
- **When it runs** (the rule the tests call): only if `block_on` includes
  `medium` (Cloudflare's measurement: little to gain when blocking on `high`),
  only for blocking findings whose `confidence` is below `high`, whose quote
  passed 1a, with no exploit that proves them, and not carried unchanged from
  a run where the check confirmed them. At most 10, most severe first.
- **`single`** (the default when turned on): one read-only checker, persona
  `flow/personas/devflow-checker.md` (adapted from Cloudflare's `verify.md`,
  with the notice), gets all selected findings at once, the threat model and
  the diff. For each: read the path at HEAD; look for a fact that makes it
  false: the control exists; the attacker does not control the input; the
  path does not exist; **the change did not make it**; the result is not a
  gain; the threat model's `Not wanted` names it. Answer `confirmed`,
  `refuted` (with `path:line` whose quote passes 1a), or `unclear` (naming the
  step it could not read), plus the severity it would have.
- **`council`** (a variant to measure): advocate and skeptic in parallel; both
  `upheld` with the same severity → holds, no judge; both `refuted` with a
  verified control → holds nothing; otherwise a judge decides; `upheld` holds
  as `contested`.
- **Rules for both:** it only removes blocks; it never adds a finding or
  raises a severity; a refuted finding stays in the comment with the reason,
  in a `refuted` list the person can restore; **fails closed**: a missing or
  malformed answer, or a finding with no verdict, blocks as before; `unclear`
  blocks.

**Tasks.** Persona(s); `review.rs`: selection, one headless call, parsing,
application in `findings.rs`; config; bench arms `check-single`,
`check-council`.

**Tests.**
- `the_check_does_not_run_when_blocking_only_on_high.rs`
- `a_high_confidence_finding_skips_the_check.rs`
- `a_refutation_without_a_verified_line_keeps_the_finding.rs`
- `an_unclear_verdict_keeps_the_finding_blocking.rs`
- `a_missing_checker_answer_leaves_every_finding_blocking.rs`
- `a_finding_proved_by_an_exploit_skips_the_check.rs`
- `no_more_than_ten_findings_go_to_the_check.rs`

**Measure.** Bench with `block_on: [critical, high, medium]`: `baseline`,
`check-single`, `check-council`. Keep a mode only if wrong blocks drop and
found does not; record the share of correct blocks removed.

**Done when.** Numbers recorded; the default stays `off` unless the bench
says otherwise.

**Rollback.** `review.check: off`.

---

### Phase 7: knowledge packs and the owner's threat model

**Goal.** Give the security reader the right knowledge for the files the
change touches, and the owner's own wants, without growing the packet much.

**Today (check first).** The security persona and `attack::ASK` list classes;
the review prompt starts from the threat model (`review.rs`); the threat model
is free-form and written by attack proposals.

**Design.**
- `flow/knowledge/` (adapted from Cloudflare's `ATTACK-CLASSES.md`, the
  companion files and `FRAMEWORK-DEFAULTS.md`, with the notice): one file per
  family (web and auth, client side, data isolation, supply chain, protocols
  and messaging, resource exhaustion, AI and LLM, desktop and IPC, cloud and
  deployment, memory safety) and one per framework.
- Selection by code, from the changed files' paths and words, capped at 6 KB
  of family text and one framework section, written into the security
  reader's packet after the persona. The meta of the run lists what was
  chosen. A change with no signal gets none.
- Threat model format: add Cloudflare's sections to devflow's file as an
  option the attack proposes and the owner edits: `Principals`, `Wanted`,
  `Not wanted`, `Validation`, `Surfaces` with `paths:` and invariants. Read at
  BASE (phase 0). `paths:` feed phase 3's cells. A model never writes
  `Wanted`, `Not wanted` or `Validation` on its own: the attack's threat-model
  proposal may suggest them, the person accepts.
- Optional owner context `<folder>/context.md` with topics and `Signals:`
  words, at most 2 KB selected per packet, read at BASE.
- `review.knowledge: off | on`, `off` until the bench says.

**Tasks.** Knowledge files with notices; selector (`crates/engine/src/knowledge.rs`,
pure, tested); packet wiring; threat model parser for the new sections
(backward compatible with free text); attack proposal template; config;
bench arm `knowledge`.

**Tests.**
- `a_change_to_a_jwt_file_gets_the_web_and_auth_pack.rs`
- `a_change_with_no_signal_gets_no_pack.rs`
- `the_packs_never_exceed_their_cap.rs`
- `the_threat_model_is_read_at_base_with_its_sections.rs`
- `a_free_text_threat_model_still_reads.rs`

**Measure.** Bench `baseline` vs `knowledge`; keep if found rises or wrong
blocks fall inside the token budget.

**Done when.** Numbers recorded; default set by them.

**Rollback.** `review.knowledge: off`.

---

### Phase 8: code map and impact radius, patterns first

**Goal.** Let the reader see who calls what changed, cheaply.

**Design.**
- `crates/engine/src/codemap.rs`, step 1 only: imports and importers,
  function definitions and route handlers per language devflow detects
  (`detect.rs`), read with plain patterns, no new dependency. Every edge is a
  lead and says so. Step 2 (tree-sitter) only if step 1 measures short.
- Kept in the lineage home by commit; rebuilt for changed files only; reads
  capped.
- Impact radius: importers and imports of changed files, and callers of
  changed functions where known, at most 40, in the packet as "## Impact
  radius" with `path:line`; also `source: impact` surfaces for phase 3.
- `review.impact: off | on`.

**Tests.**
- `a_file_that_imports_a_changed_file_is_in_the_impact_radius.rs`
- `an_edge_the_map_cannot_resolve_is_never_guessed.rs`
- `the_code_map_is_rebuilt_only_for_changed_files.rs`

**Measure.** Bench `baseline` vs `impact`.

**Rollback.** `review.impact: off`.

---

### Phase 9: the defender (blue)

**Goal.** A first fix aimed at the root cause, before the bypass turn.

**Design.** Persona `flow/personas/devflow-defender.md`, read only, headless;
runs only for a sandbox-confirmed hole at `block_on` (with its control).
Input: the hypothesis (`root`, `cause`, `fix`, `record`), its exploit and
control, the code around `root`. Output in the run folder:
`defense/<id>.patch` (shuts the cause at its root, every variant with the
same `root` and `cause`) and, when `record` is `none`, the security record it
adds. devflow never applies it; the attack's `next` tells the session to read
it, apply what holds, run `prove`; the bypass turn attacks the fix as today.
`stages.attack.defender: off | on`, `off`.

**Tests.**
- `a_confirmed_hole_at_block_on_gets_a_defense_patch.rs`
- `the_defense_patch_touches_only_files_in_the_repository.rs`
- `devflow_never_applies_a_defense_patch.rs`

**Measure.** Attack bench: bypass rate of fixes with and without the
defender.

**Rollback.** `stages.attack.defender: off`.

---

### Phase 10: lessons (purple), evidence-gated

**Goal.** Each run teaches the next, with the person deciding what sticks.

**Design.** `crates/engine/src/lessons.rs`; ledger `lessons.jsonl` in the
lineage home. A lesson: `cue` (class, cause, file glob), `action` (≤ 320
characters), at least one evidence row. Sources: a confirmed hole; a finding
the person marked false positive ("do not report again without new
mechanics"); a bypass; `missed_by_review`. A reversed disposition withdraws
its evidence; no evidence → retired. `lessons: off | shadow | inject`,
`shadow`; `inject` adds at most 8 to packets as prior outcomes, data not
instructions. Adoption into an overlay or the payloads is the person's
`devflow lessons adopt <id>`, which shows the last bench comparisons. Lessons
never touch the gate, `block_on`, the sandbox, targets or a persona's rules.

**Tests.**
- `a_lesson_without_evidence_is_refused.rs`
- `a_false_positive_becomes_a_negative_lesson.rs`
- `a_reversed_disposition_withdraws_its_lesson.rs`
- `in_shadow_no_lesson_reaches_a_packet.rs`
- `a_lesson_is_adopted_only_by_the_persons_command.rs`

**Measure.** Bench `baseline` vs `inject` on cases with prior runs.

**Rollback.** `lessons: off`.

---

## 8. Config added

```yaml
review:
  coverage: shadow        # off | shadow | enforce          (phase 3, 5)
  check: off              # off | single | council          (phase 6)
  knowledge: off          # off | on                        (phase 7)
  impact: off             # off | on                        (phase 8)
stages:
  attack:
    control: required     # required | off                  (phase 1)
    coverage: shadow      # off | shadow | enforce          (phase 3, 5)
    defender: off         # off | on, or { enabled, model } (phase 9)
security:
  actors: [anon, member, admin]   # role names only         (phase 3)
lessons: shadow           # off | shadow | inject           (phase 10)
```

A `devflow.yaml` that says none of this runs as 0.8.0 did, plus phase 1's
code checks, coverage reported in `shadow`, and phase 0's confirmation when a
change loosens the review.

## 9. Schemas changed

| Schema | Added | Phase |
|---|---|---|
| `devflow-findings.schema.json` (finding) | `change`, `confidence`, `quote` (engine-written) | 1 |
| `devflow-findings.schema.json` (report) | `coverage`, `not_reviewed`, `debrief`, `coverage_dropped` | 4 |
| `devflow-findings.schema.json` (report) | `refuted` list, `check` verdicts | 6 |
| attack answer (in `attack.rs`) | `control` per exploit; `coverage`, `debrief` | 1, 4 |
| `devflow-coverage.schema.json` (new) | cells, states, evidence | 3 |
| threat model sections | `Principals`, `Wanted`, `Not wanted`, `Validation`, `Surfaces` with `paths:` | 7 |

Every new field is optional in what devflow reads, so 0.8.0 run folders still
read.

## 10. Measurement plan

- **Where:** `cargo xtask review-bench` (phase 2) and
  `cargo xtask attack-bench` (exists), each with `--compare`.
- **What:** found, missed, wrong blocks, median tokens, median wall time,
  findings per review, questions to the person per item, holes confirmed,
  hollow exploits caught, bypass rate.
- **How:** decide on `dev`, confirm on `test`; one variant per feature;
  default changes only with numbers in `docs/measurements/`.
- **When:** at the end of every phase from 1 on.

## 11. Risks

| Risk | Mitigation |
|---|---|
| Noise for the person | Section 4.3; one question per kind; top 5 |
| Coverage theatre | Quote check; citation never cleans a high attack cell |
| Attackers cannot write controls | One example per framework; bench rate; `control: off` as a last resort |
| Checker removes real blocks | Off by default; only with `medium` in `block_on`; fails closed |
| Packet growth | Caps; knowledge and impact off until measured |
| Bench cost | Small `dev` set first |
| Licence slip | Section 5.2; review every adapted file for its notice |

## 12. Decisions for the maintainer

1. Phase 0: is "a line removed from an overlay" too strict when an overlay is
   rewritten for clarity?
2. Phase 1d: should a missing control be an error from the first 0.9 attack,
   or a warning for one release?
3. Phase 1c: should `pre_existing` findings go to `Left`, or to a separate
   "known debt" list?
4. Phase 2: how many cases for the first `dev` set, and which model runs the
   bench?
5. Phase 6: which tier for the checker?
6. Phase 7: should the knowledge packs be copied into the repository (with
   the notice), or fetched at setup time?
7. Phase 10: should adopted lessons live in the repository or only in the
   person's cache?
