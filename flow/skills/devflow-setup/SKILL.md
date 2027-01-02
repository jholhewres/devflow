---
name: devflow-setup
description: Use when a person wants [[devflow]] set up, switched on, changed or fixed in a[[+devpit#2::]] project (devflow.yaml and its stages, checks, reviewers, gate or Decisions mode), or asks what [[devflow]] would do here before it is on.
license: Apache-2.0
---

# Devflow: setup

Set [[devflow]] up for a project through [[its MCP tools. devflow]] detects what it can
(test commands, E2E tooling, the agent CLIs signed in, a Decisions key, the
glossary and ADRs) and recommends a setup; you show the preview, ask only what
detection left open, and write the file once the person says yes. Switching
[[devflow]] **on** is the person's [[own yes::own yes, to the one question the tool asks them or in
a terminal,]] never yours.

## Ground rules

- **Preview before write.** {{tool:setup}} and {{tool:set}}
  preview by default and write only with `"apply": true`, which follows an
  explicit yes to the latest preview.
- **Facts are [[devflow's,]] decisions are the person's.** Detection answers what is
  in the repo; the person answers what detection could not settle.
- **One decision at a time,** each with your recommendation.
- **Let the person pick.** When your client has a tool for asking the person
  multiple-choice questions (Claude Code's `AskUserQuestion`), ask each
  decision and each yes through it, your recommendation first as
  `<answer> (Recommended)` with the reason as its description. What it asks
  about, the preview or the restate, is still shown as text first. Without
  one, ask as text, as shown below.
- [[**devflow#2::**devflow]] does not commit.** The files it writes are the person's to commit.
- **Activation is [[a yes.**::the person's yes.**]] Writing the file leaves [[devflow]] off; [[the yes::once
  it is written, {{tool:setup}} asks the person one question through the
  client, and their yes to it switches devflow on. Where the client cannot
  ask, they run `devflow setup` in a terminal, or you run it with `--yes`
  when they asked you to in this conversation, never on your own: it is kept
  as an agent's, and what it prints is theirs to see. Nothing you pass a tool
  is their yes. Moving Decisions from `shadow` to `enforce` waits for their
  command in a terminal (`devflow config set decisions.mode enforce`).]]

## Steps

### 1. Read the state

Call {{tool:status}}. It answers with the state (`no file`, `disabled`,
`active`, `invalid`), what [[devflow#2::devflow]] detected with the file each fact came from,
and the current `devflow.yaml`.

| State | Go to |
|---|---|
| `no file` | step 2 |
| `invalid` | show the error with its line and field, then step 5 to fix that field |
| `disabled` | show the file; on "switch it on", step 4's last paragraph |
| `active` | step 5 for the change the person asked for |

Done when you can say the state and list each detected fact with its source.

### 2. Preview the recommended setup

Call {{tool:setup}} with `{"preset": "recommended"}` and no `apply`.
The recommended setup is: briefing and plan approved by the person; the
detected checks, each as a script under [[`.devflow/scripts/`]], a
detected E2E command under `stages.execution.release` (run once for a
release, not for each [[item]]); one reviewer, with the security persona, and
`review.scale: true`; findings merged as they are (`consolidate: none`); the
attack stage on a sensitive diff (`stages.attack.run: sensitive`: past small,
touching a sensitive path or adding a line that reaches a sink, which runs a
large model); the `devflow-done`
gate; Decisions in `shadow` when a key exists, with no brief
rubric and the plan rubric as advice.

Show the preview as a short list (stages, each check with its command and the
file it came from, the release checks apart, reviewers, gate, Decisions), then the open decisions from
step 3, if any. A command found that cannot run here is not recommended: its
program is not installed, or a `make` target's recipe calls one that is not.
The preview's `unavailable` says which and why; show each.

Done when the preview is shown and nothing was written.

### 3. Ask what detection left open

An open decision is one the preview could not settle from the repo:

- no test command found, or more than one candidate;
- an E2E tool configured (Playwright, Cypress) with no command that runs it;
- a reviewer CLI installed but not signed in;
- a command found that cannot run here (install what it names, or pick another);
- a scanner found on this machine, its check offered and not added: a yes
  sets `stages.execution.checks.<its name>` to that check (its name, run and
  report);
- Decisions set up here while the review merges its findings as they are:
  a yes sets `review.consolidate` to `jev`, and each finding is then sent to
  Decisions;
- a Decisions key with the project opted out.

Ask the first open decision, alone:

```
**<short title>**: <the question, with the options>
→ Recommended: <answer>, because <reason>.
```

With a question tool, the answer comes back in this turn: fold it into the
setup as a `set` entry (step 4) and ask the next one. As text, end the turn and
wait, and ask the next one in the next turn. Never ask what the preview already
settled.

Done when every open decision has an answer, or there was none.

### 4. Apply, then say what is left to the person

When every decision is answered, restate the setup in one short list (or point
at the preview when nothing was asked), ending with:

```
Reply **yes** to write these files, or change any line.
```

With a question tool, ask it as `Yes, write them (Recommended)` and `Change
something` instead of the last line; otherwise end the turn. On an explicit,
unconditional yes to that restate, or the yes option picked, call:

```json
{
  "preset": "recommended",
  "set": { "stages.execution.checks": [{ "name": "unit", "run": "make test", "report": "junit" }] },
  "apply": true
}
```

`set` holds the answers as dotted paths over the preset; leave it out when
nothing was asked. Use `"preset": "custom"` only when the person rejected the
recommended setup as a whole.

An answer with `"applied": false` wrote nothing: the setup changed since the
preview the person saw (a [[`devflow config` command run,]] a key saved). Show
them the new preview and ask again.

[[the one question::The call that writes the files then asks the person one question through
the client, when devflow is not on here yet. Its text says what their yes does: it switches
devflow on in this project on this machine and, when the attack stage is on,
sets the exploit test command and the image devflow found. The answer is
theirs alone: an argument of yours is never a yes, and after their no the
question is not asked again for five minutes, so do not call again to ask.

]]Reply with the files [[devflow wrote (`.devflow/devflow.yaml`,]] `scripts/`,
`.gitignore` ignoring `runs/`) and any check script it removed (`remove`: one
it wrote that no check runs) or left (`unused`: one the person changed), that
they are theirs to commit on the default branch, and whether
[[devflow]] is on as the tool's note says: [[unless on::with `switched_on` true it is on,
and nothing is left for them to run; otherwise (their no, or a client that
cannot ask, as the note says)]] [[**devflow]] is still off until they [[activate::run
`devflow setup` in a terminal]]**[[for the person::, the one command in `for_the_person`]]. End the turn.

Done when the tool reported the files written and the reply says [[how activation stands::whether
devflow is on and, when it is not, the command it waits for.]]

### 5. Change one field

Call {{tool:set}} with the field as a dotted path and its new value,
without `apply`:

```json
{ "path": "review.block_on", "value": ["critical"] }
```

More reviewers are more items of `review.reviewers`, each
`{ "agent": "codex", "persona": "devflow-spec", "model": "…" }` on that CLI's
own sign-in; `review.consolidate` says how their findings become one list:
`none` (the default: merged as they are), `agent` (one model pass) or `jev`
(Decisions, else a model pass).
`review.scale` (`true`, as the recommended setup writes it, or
`{ small_lines, sensitive, sinks }`) sends a small diff that touches no
sensitive path, and adds no line that reaches a sink (`sinks: false` reads
names and size alone), to one `devflow-all` reviewer instead; a re-review always goes to one,
unless it says `false`. `stages.execution.release` holds
checks run once for a release, by name, never for [[an item's]] evidence or the
gate. `decisions.rubrics.plan` opts the plan rubric in: only then does
`enforce` hold a plan; otherwise its answer is advice. [[devflow's personas are read from devflow,::devflow's personas are read from devflow,]] never copied: to
customize one, write it as [[`.devflow/reviewers/<a]] new name>.md` and
name that persona in `review.reviewers`. A check added here gets a script
under `scripts/` of its own, as the setup's do.

A check's `report` is the file it writes into [[`$DEVFLOW_REPORT_DIR` for devflow]]
to read test by test (`junit`, `vitest`, `jest`, `cargo`, `go`); one that writes
none, and leaves it out or says `none`, is judged by its exit code: 0 passed,
127 not run (its command was not found), anything else failed.

`report: sarif` is a static analyser's: any tool that writes SARIF 2.1.0
(semgrep, gosec, trivy, gitleaks, CodeQL, …), such as
`semgrep --config p/default --sarif --error -o "[[$DEVFLOW_REPORT_DIR]]/semgrep.sarif"`.
It is judged by its report, never its exit code (`--error` exits 1 for the
very findings it was asked for): a report read passes, none is inconclusive,
and a tool that says its own run failed fails. Each result becomes a finding
at its file and line, named in the evidence and the review's packet, and
never holds the [[item.]] A location outside the project is left out unread,
and the report is kept without the code each result quotes. A rule's
message may still quote what it matched: run a secret scanner with its own
redaction too (`gitleaks --redact`).

A stage's `model` (`stages.<stage>.model`) and a reviewer's
(`review.reviewers.<persona>.model`) are a tier, `small`, `default` or `large`,
or a model id; {{tool:set}} refuses anything else with what to write, and {{tool:status}}
lists each one's model and where it came from (`models.origins`). A path names
an item of a list by its place, or by its name: a stage by its name, a
reviewer by its persona, a check by its `name`; a name two items share is
refused, with their places, and a name no item has adds the item, when the
value carries that `name`.

`stages.attack` is a stage of its own after review (`devflow-attack`):
`run` (`off` when the file names no attack stage; `sensitive` when it names
one with no `run`, and what `devflow setup` writes; `per-item`; `release`),
`model`, `test` (the command that runs one exploit test), `sandbox` and
`image`, `regression`, `attackers` (each an `agent`, a `model` and a `lens`:
`access`, `injection`, `model`, `supply` or `logic`, where its turn starts)
and `concurrency`, `rounds` (how many attacks in a row may leave a hole open
before the person decides, 3 unless said), `feedback` and `bypass` (`on` unless `off`: each attacker's
second turn on what the sandbox showed, and one more turn to get past a
proven fix). `budget` is no longer read: devflow measures an attack by time,
tokens and outcome, and its turn is held by its timeout alone; one an older
devflow wrote is said by `status` and `doctor`, never applied. `review.attack` is its older name: saying both makes the
file invalid. Only an exploit test that ran confirms a hypothesis.
`security.targets` lists the project's own running instances the attack may
send requests to (loopback, `localhost`, `host.docker.internal` or a docker
service's name), and `security.stack` a compose file whose services are
targets too; like `enabled`, they are the person's: {{tool:set}} and
{{tool:setup}} refuse `security.*`, and the person confirms them in a
terminal (`devflow config set security.targets
'["http://localhost:8080"]'` shows each target and asks) or ticks them in
the question the attack asks through the client. `devflow setup --attack`,
in a terminal, asks everything the attack needs at once.

The attack's exploits run in docker on this machine: `sandbox: auto` takes
it, and bwrap only where docker has no image for them. Neither ask nor offer
another place. When the person asks for one, `devflow-attack` says how
("Another machine"): it is kept on their machine, never in devflow.yaml.

Two optional fields keep a check off what it shares. `requires` is a probe run
first, such as `pg_isready -q`: when it fails the check is not run rather than
red, since what it needs is down, not the code. `exclusive` names a lock, such
as `postgres-test`: checks naming the same one never run at once, across [[items]]
and worktrees, and the one holding it is given [[`$DEVFLOW_LOCK_POSTGRES_TEST`.]]

Show the before and after, ask for a yes (through the question tool when
there is one), then call it again with `"apply": true`. `enabled` and `decisions.mode: enforce` go through the
person's [[command,]] like activation: tell them [[which to run::which to run in a terminal
(`devflow setup` to switch devflow on, `devflow config set decisions.mode
enforce`)]] instead of setting them.

Done when the tool reported the change written, or the reply says which [[command]]
the change waits for.
