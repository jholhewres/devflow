# Configuration

devflow reads `devflow.yaml` in `.devflow/` (or `.devpit/devflow/` in a
project on devpit's Devflow, read where it is). `devflow setup` writes it;
`devflow config` reads and changes it, field by field.

## Commands

| Command | Does |
|---|---|
| `devflow setup` · `doctor` | set up this machine and project, switched on with the attack ready in one yes · check them |
| `devflow setup --attack` | only the attack's question again: switched on, its stage on, the exploit test command and image while none is set (`--test` and `--image` answer in place of what was found; over one devflow.yaml sets, each asks "replace <old> with <new>?", and with nobody to ask it is refused with the `devflow config set stages.attack.test` or `stages.attack.image` line that sets it), then the targets it may reach ([security](security.md)) |
| `--yes` on `setup`, `setup --attack`, `config set` and `stage confirm` | for an agent, when the person asked for it: says yes for them, shows each thing accepted and keeps it as an agent's; what only the person decides is refused, or left and listed ([security](security.md)) |
| `devflow doctor --attack` | prove the attack's sandbox and exploit test command with a canary of two tests, one red and one green, no model called ([security](security.md)) |
| `devflow config get` · `set <path> <value>` | read or change `devflow.yaml` |
| `devflow config confirm <item>` | on a terminal, let a work item's change loosen devflow's own review (lower `block_on`, drop a reviewer, attack less often, trim an overlay, a rubric or the threat model's `Wanted`); until then the gate holds it and its review reads the settings as the item's start had them ([security](security.md)) |
| `devflow status` | each stage's and reviewer's model, where it came from, and what the newest review spent (`spent`) |
| `devflow status --attack` | what the attacks confirmed, their time and tokens, how long a hole stays open, which causes come back, and the run mode they suggest |
| `devflow attack <item>` · `--range A..B` · `--surface <path>...` | attack a work item, a release range in CI, or files as they stand ([security](security.md)) |
| `devflow payloads list` · `table` · `add` | the attack's payload repertoire |
| `devflow lessons list` · `adopt <id>` | what earlier runs taught the project; on a terminal, take one into a reviewer's overlay |
| `devflow jev setup` · `test` | Decisions (Jev) through OpenRouter, opt-in |
| `devflow update` · `version --json` | install the latest signed release now ([install](install.md)) · this version and the host protocols |
| `devflow host` | one call from a host app (devpit) over stdio JSON-RPC |

## The flow

Ask your agent for the work. It briefs it, plans it into work items
(`.devflow/work/`) after your yes, builds each test-first, runs the checks
(`evidence`), has it reviewed headless on your own reviewer CLIs (`review`),
attacks it when due (`attack`), and may call it done only when `gate`
passes.

## Acceptance criteria

A work item's acceptance criteria are the checkboxes under
`## Acceptance criteria`. A project that writes them under a heading of its
own names it, and both are read, in the evidence and at the gate:

```sh
devflow config set criteria.headings '["Done when"]'
```

## Models

| Preset | Runs |
|---|---|
| `economy` | the work and the reviewers on a small model, and an analysis of a large or sensitive diff on a large one ([measured](measurements/2026-11-presets.md): the one to write) |
| `quality` | everything on a large model |
| none | only the work's session opens small; reviews run as they did |

A stage's own `model` (`small`, `default`, `large` or a model id) and a
reviewer's `model` win over the preset. A model is a tier, exactly, or a
model id; anything else is refused with what to write. To plan and review on
a large model and execute on a small one:

```sh
devflow config set stages.plan.model large
devflow config set stages.execution.model small
devflow config set stages.review.model large   # every reviewer that names no model of its own
devflow config set review.reviewers.devflow-security.model claude-opus-5-5   # one reviewer, by its persona
devflow status   # each stage's and reviewer's model, and where it came from
```

A path names a list's item by its place or its name: a stage by its name, a
reviewer by its persona, a check by its `name`. A name no item has adds the
item, when the value carries that `name`:

```sh
devflow config set stages.execution.checks.gitleaks '{"name":"gitleaks","run":"gitleaks detect --no-banner --redact","report":"none"}'
```

## Attackers

`stages.attack.attackers` declares up to four attackers, each an `agent`, a
`model` and, when you want one, a `lens`: where its turn starts reading.
`access` (who may do what, and across tenants), `injection` (what reaches a
sink), `model` (what a model reads and what its output reaches), `supply`
(dependencies, build and configuration) or `logic` (steps skipped, repeated
or raced); any other word is refused, naming those devflow knows. It still
reports any hole it finds, and the attack's report names each attacker's
lens beside what it found ([security](security.md)).

```yaml
stages:
  - uses: builtin/attack
    attackers:
      - { agent: claude, model: large, lens: access }
      - { agent: codex, lens: injection }
```

Each attacker answers once more to what the sandbox showed of its exploits,
and hunts each hole it confirmed across the repository; a proof that shows a
hole shut gives the first attacker one more turn to get past the fix. Both
are on unless switched off:

```sh
devflow config set stages.attack.feedback off   # no second turn, no hunt for variants
devflow config set stages.attack.bypass off     # a proven fix is not attacked again
```

After its first attack an item is attacked by its changes: the fixes are
proven, then only what changed is attacked. When three attacks in a row leave
a hole open at `block_on`, the item stops until the person decides
([security](security.md#rounds)):

```sh
devflow config set stages.attack.rounds 5      # 1 to 10; 3 unless said
devflow attack <item> --continue               # on a terminal: let it go on
devflow attack <item> --whole                  # attack all of its change again
```

A red exploit confirms only when its control, a test in the same file on the
same path with a benign input, passes beside it (`stages.attack.control:
required`, the default since 0.9.0). Switching it off confirms on red alone,
as before; a change that switches it off is held until the person confirms
it ([security](security.md#a-change-cannot-loosen-its-own-review)):

```sh
devflow config set stages.attack.control off    # red alone confirms
```

## Review scale

`review.scale: true` sends a small diff (at most `small_lines` changed lines,
80 unless set) that touches no `sensitive` path and adds no line that
reaches a sink (running a command, building a query, opening a path,
fetching a URL, deserializing, rendering a template, a cipher or a
credential: see [security](security.md)) to one `devflow-all` reviewer;
anything else gets `review.reviewers` and, with `stages.attack.run:
sensitive`, the attack. The review says why in its `scale`. To size by
names and lines alone:

```sh
devflow config set review.scale.sinks false
```

With the review not scaled, `scale: { enabled: false, sinks: false }` keeps
the fields for the attack: every review gets the configured reviewers, and
`sensitive` sizes a diff by those fields instead of the defaults, as does
the analysis of a large or sensitive diff (`review.analysis`, on with a
preset). A bare `scale: false` has no fields to set one by one; set the map
whole:

```sh
devflow config set review.scale '{"enabled":false,"sinks":false}'
```

## The second check

`review.check` has the findings that block read once more
([security](security.md#the-second-check)): `off` (the default), `single` or
`council`. It runs only where `review.block_on` has `medium`:

```yaml
review:
  block_on: [critical, high, medium]
  check: single
```

## Notes on the kind of code

`review.knowledge: on` (`off` by default) tells the security reader, and only
it, about the kinds of code the change touches
([security](security.md#notes-on-the-kind-of-code)):

```yaml
review:
  knowledge: on
```

## The impact radius

`review.impact: on` (`off` by default) adds to the review's packet who reaches
the changed code ([security](security.md#the-impact-radius)).

## Lessons

`lessons` says what earlier runs teach the next ([security](security.md#lessons)):
`off`, `shadow` (the default: kept, and named by the run that would have told
them) or `inject` (told to the reviewers and the attacker as data).

## Coverage

`review.coverage` and `stages.attack.coverage` count the risky spots of a
change and which were looked at ([security](security.md#coverage)): `off`,
`shadow` (the default: reported, holding nothing) or `enforce` (the gate holds
an item while a mandatory one is open; `devflow coverage waive` lets it be done
without one). `security.actors` names the project's roles, at most 8,
each asked of what only some may do; names only, never an account:

```yaml
review:
  coverage: shadow
stages:
  attack: { run: sensitive, coverage: shadow }
security:
  actors: [anon, member, admin]
```

## Decisions

With a key kept (`devflow jev setup`) and `decisions: { use: true }`,
`review.consolidate: jev` sends each of a review's findings to Decisions,
never the diff, under its daily cap: in shadow its word is only recorded,
and once acting it sets aside what it calls not real and joins the same
problem said twice. Where Decisions cannot answer, the review falls back to
one model pass, or merges the findings as they are. The setup offers it as
an open decision where a key is kept, and writes it only on a yes:

```sh
devflow config set review.consolidate jev
```

`devflow doctor`, `devflow status` and the `status` tool's `decisions`
read the decision log and call nobody. When the project's last call
failed, they say Decisions is on here but cannot answer, with the reason in
one short line (at most 160 characters, never the key), and `devflow jev
test` to check the key and the provider. Once a call answers, doctor says
ok again.

## Keys

The OpenRouter key Decisions uses is read from `OPENROUTER_API_KEY` or kept
in `~/.config/devflow/credentials` (mode 0600): never in the repository,
never printed.
