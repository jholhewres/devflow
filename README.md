<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/devflow-logo-dark.svg">
    <img src="docs/assets/devflow-logo.svg" alt="devflow, by devpit.app" width="420">
  </picture>
</p>

<p align="center">
  An evidence-gated engineering flow for coding agents, as an MCP server and plugin.
</p>

<p align="center">
  <b>English</b> &middot; <a href="README.pt-BR.md">Português</a>
</p>

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/assets/devflow-flow-attack-narrow.svg">
    <img src="docs/assets/devflow-flow-attack.svg" alt="briefing, context, plan, execution, review, attack when due (exploit tests in a sandbox with no network), completion; done only when checks are green after the last change, every acceptance criterion is proven, the review has no blocking findings and no confirmed exploit is open" width="100%">
  </picture>
</p>

Work is done when the evidence says so, not when the agent says so: checks
green after the last change, each acceptance criterion proven by a test or a
proof file, a review that blocks nothing and no confirmed exploit open.
Configuration, work items and their runs live in your project, in
`.devflow/`; the runs stay out of git.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/jholhewres/devflow/main/install.sh | sh
devflow setup
```

The installer checks the release's checksum, and its signature when minisign
is installed, and registers devflow with the agent CLIs and IDEs it finds.
`devflow setup`, run in your project, writes `.devflow/devflow.yaml` and
switches devflow on after your yes; `devflow doctor` checks it. devflow then
keeps itself current, from signed releases only. Options and updates:
[docs/install.md](docs/install.md).

On Windows, in PowerShell, with [Git for Windows](https://git-scm.com/download/win):

```powershell
irm https://raw.githubusercontent.com/jholhewres/devflow/main/install.ps1 | iex
devflow setup
```

On Windows (x86_64) the flow, its checks, reviews and gate run; the attack does not yet, and says so
([what Windows has](docs/install.md#windows)).

## Use

| Tool | What it gets |
|---|---|
| Claude Code | plugin: MCP tools, `/devflow:<stage>` skills, `/devflow:status`, `/devflow:pr`, reviewer subagents, the gate's Stop hook; the MCP server also in the user config, so a session that loads another plugin named devflow keeps it ([why](docs/integrations.md#claude-code-and-another-plugin-named-devflow)) |
| Codex | MCP tools, the gate's Stop hook (trusted in Codex's `/hooks`), `AGENTS.md` in a project ([how](docs/integrations.md#codex)) |
| Gemini CLI | extension: MCP tools, the stage skills and `GEMINI.md` |
| Cursor | MCP tools, the gate's stop hook, the project's rule ([how](docs/integrations.md#cursor)) |
| OpenCode, VS Code, Antigravity, Windsurf (Devin Desktop) | MCP tools |

Then ask your agent for the work. It briefs it, plans it into work items
after your yes, builds each test-first, runs the checks as evidence, has it
reviewed headless on your own reviewer CLIs, attacks it when due, and calls
it done only when the gate passes.

## Review Attack

A pentest of your code, run by an agent. An attacker looks for a way in and
writes a test that exploits it. devflow runs that test in a sandbox with no
network. There, a finding is confirmed only if the exploit works and a
harmless twin test, its control, passes.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/assets/devflow-attack-narrow.svg">
    <img src="docs/assets/devflow-attack.svg" alt="the code goes in; the attacker only reads, and writes hypotheses, each with an exploit test and a control; a sandbox with no network runs them, and the attacker gets one second turn; confirmed holds the work item until its fix is proven, then the fix is attacked again; not confirmed is reported, to read or follow up" width="100%">
  </picture>
</p>

Use it only on code you own or are authorized to test.

### Set it up

```sh
devflow setup            # the whole flow, with the attack on
devflow setup --attack   # only what the attack needs
devflow doctor --attack  # proves the sandbox and the test command; calls no model
```

It needs git, bubblewrap (Linux) or docker, and an agent CLI you are logged
in to (Claude Code, unless you configure another). Setup finds the exploit
test command for Vitest, Jest, cargo, go test, pytest, PHPUnit and Pest. For
any other runner, set `test` and `image` yourself.

### In the flow of a work item

The attack comes after the review. `stages.attack.run` decides when:

| `run` | Attacks |
|---|---|
| `sensitive` | a change that is large, touches a sensitive path or reaches a risky call (a command, a query, a file path). What setup writes in a new project |
| `per-item` | every item, and then each change made since |
| `release` | only when you ask |
| `off` | never |

A confirmed exploit whose severity is in `review.block_on` (critical and
high by default) holds the item. Fix it, commit, and prove the fix: the
exploit must fail as before on the old code and pass on the new. The
attacker then gets one turn to get past the fix. An attack that is due and
did not run holds the item too. So does a severe exploit test whose
environment or build failed.

```sh
devflow attack 3                 # attack work item 3
devflow attack 3 --prove <run>   # prove its fixes
```

### On its own

A range of commits or a set of files needs no `devflow.yaml`, no work item
and no gate. Where devflow is not on, it detects the test command and the
image, and writes only the two result files in your project. Where it is on,
it uses your settings.

```sh
devflow attack --range v1.2.0..HEAD          # what changed between two commits
devflow attack --surface src/auth src/api    # files and folders as they are at HEAD
```

Only committed code is read. Or ask your agent: "attack item 3", "attack the
range v1.2.0..HEAD", "attack src/auth as it stands".

### Configure it

In `.devflow/devflow.yaml`:

```yaml
stages:
  - uses: builtin/attack
    run: sensitive     # when it runs: the table above
    # runs one exploit test; setup finds it
    test: go test -v -run "$DEVFLOW_EXPLOIT_TEST" "./$(dirname "$DEVFLOW_EXPLOIT")"
    image: golang:1    # the docker image it runs in
    attackers:         # up to four, each with its own model and starting point
      - { agent: claude, model: large, lens: access }
      - { agent: claude, model: default, lens: injection }
    concurrency: 2     # how many attackers work at once
security:
  targets: ["http://localhost:8080"]  # your own running instance; yours to confirm
```

- `lens` is where an attacker starts reading: `access`, `injection`,
  `model`, `supply` or `logic`.
- `targets` takes only local addresses, and counts only once you confirm it:
  when your agent's client asks you, or on a terminal with `devflow config
  set security.targets '["http://localhost:8080"]'`. The sandbox has no
  network, so tests against a target are run by your agent's session. To
  attack a running app inside the sandbox, in a work item's attack and with
  docker, use a [local stack](docs/security.md#a-local-stack-to-attack).
- There is no key for a time or token limit. Each attacker's turn stops at
  40 minutes. To spend less, use fewer attackers, a smaller `model` or `run:
  release`. In November 2026, before the second turn existed, one attacker
  on a change of about 700 lines took 6 to 8 minutes and read 0.7 to 0.9
  million tokens ([measured](docs/measurements/2026-11-presets.md)). Expect
  more now.

### Reports and CI

An item's reports are in `.devflow/runs/<item>/<run>/`, as markdown, JSON
and SARIF, with issue drafts. A range's or a surface's stay in devflow's
cache, outside the repository; the command prints where. `devflow status
--attack` sums up the attacks of a project with devflow on.

`--range` and `--surface` also write `devflow-attack.sarif` and
`devflow-attack.junit.xml` in the current folder. They exit 1 on a confirmed
exploit in `block_on`, or on one that severe whose environment or build
failed, and 2 when the attack itself could not run or left a hypothesis there
not run. With no working sandbox
or test command, these commands do not run the exploits: each is a warning,
and one in `block_on` ends them with 2. [GitHub Actions and Jenkins examples](docs/security.md#in-ci).

### What it never does, and its limits

- It does not attack other people's hosts, publish its findings or work
  around a model's refusal.
- In a public repository, take care: a work item's file lists what the attack
  found, and a CI log shows where each severe confirmed hole is.
- It does not find everything. No finding does not mean no hole.
- The attacker is a model you choose: the code it reads goes to that model's
  provider.
- With no working sandbox, your agent's session runs the exploit tests, with
  your permissions, and devflow does not check their control.

Details: [docs/security.md](docs/security.md). What the sandbox enforces:
[SECURITY.md](SECURITY.md).

## Docs

| | |
|---|---|
| [Configuration](docs/configuration.md) | commands, `devflow.yaml`, acceptance criteria, models, keys |
| [Security and attack](docs/security.md) | the security reviewer, the attack stage, its sandbox, time and tokens, reports and CI |
| [Integrations](docs/integrations.md) | what each agent CLI and IDE gets, and how |
| [Install and updates](docs/install.md) | the installer's options, self-update, signed releases |
| [Design and releases](docs/plan.md) | how devflow is built, and what each release changed |
| [SECURITY.md](SECURITY.md) | what devflow touches, and what the sandbox enforces |
| [Contributing](CONTRIBUTING.md) | how to build, test and send a change |

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE).

---

<p align="center">devflow is made by <a href="https://devpit.app">devpit.app</a>.</p>
