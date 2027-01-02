# Security and attack

devflow looks at a change's security twice, in different ways:

- **The security reviewer** reads the change during review and judges it.
- **The attack** is a stage of its own after review: it tries to exploit
  the change and keeps only what an exploit test proved.

Before either, a plan item that crosses a trust boundary names its abuse
cases, each an acceptance criterion a test proves. devflow does not sandbox
the agent's own shell: [SECURITY.md](../SECURITY.md) says what it touches and
what its sandbox enforces.

The other stages speak of security too. The briefing settles who writes the
data the work reads and what must never happen with it. The context reads
the threat model and the newest attack reports, lists each cause confirmed
before in the files the work touches, and takes the threat model's controls
as lines the change must never break. The completion hands on what security
left open (holes carried, hypotheses not run or tried with no sandbox run
that settled them, not reproduced, variants outside the diff, holes and
refused attempts that leave no record, the review's attack findings no run
confirmed) as follow-ups, never as fixed.

This page describes the security reviewer and the attack as they work in
0.13, limits included.

**On Windows the attack does not run.** There is no sandbox for it there yet,
and the attack runs no exploit without one: the `attack` tool and command refuse,
`doctor` and `status` say so, and the gate holds what the attack is due on.
`review.verify`, off unless set, is another thing: it asks your session to run
a finding's PoC, under the session's own permissions, on every system.

## The security reviewer

`devflow-security` is the review's security axis, beside `devflow-spec` and
`devflow-standards`. It reads the review packet (BASE, HEAD, the diff, the
work item, its criteria and the evidence), names the trust boundaries the
diff touches, runs STRIDE over each, and answers with findings, each with a
severity, the line it quotes and, for a `critical` or `high`, a PoC: the input
an attacker sends and what happens.

- **When it runs:** on every review. It runs headless on the agent CLI that
  `review.reviewers` names for it; a persona not listed there is reviewed by
  the session itself. With `review.scale`, a small diff that touches no
  sensitive path and adds no line that reaches a sink, and any re-review, is
  read by one `devflow-all` reviewer that covers all three axes.
- **A sink, whatever the file is called:** a line the diff adds that runs a
  command, builds a query, opens a path, fetches a URL, deserializes,
  renders raw HTML or a template, or names a cipher, a password, a token, a
  secret, a credential, a cookie or an `Authorization` header makes the
  diff not small: every reviewer reads it and the attack is due. The
  review's `scale` names the kind, the file and the line, never the code.
  It is a heuristic and says so: call and module names (`exec.Command`,
  `subprocess.`, `innerHTML`) found where a name starts and ends; `exec(`,
  `execSync(` and `spawn(` only called on their own, not as a method or a
  path's (`regex.exec(`, `thread::spawn(`) nor where a function of that
  name is defined; Rust's `Command::new(` only in a file whose lines the
  diff shows bring in `process::Command`, since clap has a `Command` too;
  and the credential and cipher words only as words of a name in code
  (`getCookie` or `"Authorization"`, not `tokenizer`, nor a sentence in a
  string or a comment; a Rust lifetime, `&'a`, opens no string). Removed lines,
  context lines, comment lines and lines of a `.md`, `.txt` or `.rst` file
  never count. `review.scale.sinks: false` goes back to names and size
  alone.
- **What it may do:** read files. It changes nothing and runs nothing (see
  "What a headless reader may do").
- **What holds the item:** a finding whose severity is in `review.block_on`
  (`[critical, high]` by default), unless one of the checks below says it
  holds nothing.
- **`review.verify`** asks the session to run the PoC of each critical and
  high and record it with the review tool's `verified`: `off` (the default)
  does not ask, `advise` asks, `required` also counts a high that no PoC run
  confirmed as a medium.
- **`review.check`** has the blocking findings read a second time (below):
  `off` (the default), `single` or `council`.

```sh
devflow config set review.reviewers '[{"agent":"claude","persona":"devflow-security"}]'
devflow config set review.verify advise
```

### The second check

With `review.check: single`, one more reader, `devflow-checker`, on the first
reviewer's agent and model, looks in the code at HEAD for the fact that makes
a blocking finding false. It runs only where `review.block_on` has `medium`,
once every axis answered, and is given at most ten findings, the most severe
first: those whose reader was not of `high` confidence, whose quote is at HEAD
and that no PoC run confirmed. On a re-review, one it confirmed before in lines
the change since did not touch is not asked again.

It only takes blocks away: it adds no finding and raises no severity. A finding
is `refuted`, and holds nothing, only with a reason devflow knows (a control on
the path, an input nobody else writes, a path that does not exist, a defect the
change did not make, no gain, the threat model's `Not wanted`) and a line
quoted at its place, which devflow looks for at HEAD. Anything else blocks as
before: `confirmed`, `unclear`, a finding left out, no answer at all. A refuted
finding stays in the comment and in the answer's `refuted`; the person's word
that it is real (`check.restored` in findings.json) makes it hold again, and so
does a PoC run that confirms it.

`council` asks two readers at once, one for each side, and a judge where they
differ; a finding the judge upholds blocks as `contested`. It spends up to
three readings where `single` spends one.

### Notes on the kind of code

With `review.knowledge: on`, the reader of the security axis (or
`devflow-all`) is given, after its persona:

- **What goes wrong in this kind of code:** at most 6 KB of the notes in
  `flow/knowledge/`, from at most three families (web and authentication,
  client side, data isolation, supply chain, protocols and messaging, resource
  exhaustion, AI and LLM, desktop and IPC, cloud and deployment, memory
  safety), and the defaults of one framework, at most 2 KB.
- **The owner's notes:** at most 2 KB of `context.md` in devflow's folder. Each
  `## ` topic has a `Signals:` line, the words of code that call for it.
- **The owner's word:** at most 3 KB of the threat model's `Wanted`,
  `Not wanted`, `Validation` and `Principals`.

Code chooses, by the changed files' paths and the words of the changed lines;
a change that calls for nothing is told nothing. A piece that does not fit is
left out whole. The two files are read as the change's BASE has them, so a
change cannot write its own exception. The answer's `knowledge` names what was
told, and the run keeps it in `knowledge.md`.

A threat model may stay free text. The sections devflow knows are `Principals`
(who may attack), `Wanted`, `Not wanted`, `Validation` (what a finding must
show) and `Surfaces`, whose `paths:` globs also seed coverage. The attack may
suggest them in its proposed update; only the person writes them in.

### The impact radius

With `review.impact: on`, the packet has an "Impact radius" section, at most
40 lines: the files that import a changed file and call a function the change
touched (with the route they serve, when they register one), those that only
import it, and what the changed files import. Each has its file and line.

devflow reads imports, function definitions and route handlers with plain
patterns in JavaScript and TypeScript, Python, Go, Rust, PHP, Ruby, Java,
Kotlin, Scala and C/C++. Every line is a lead, not proof: an import that names
no file of the repository, or that two files could be, is left out. The map is
kept in the project's cache, outside the checkout, and reads again only the
files whose content changed; the run keeps the section in `impact.md`. Up to
five callers also seed a coverage cell each, which is never mandatory.

## Lessons

Each run may teach the next. A lesson has the files that recall it, one action
of at most 320 characters in devflow's words, and the evidence it stands on:

- a hole the sandbox confirmed, said apart when no review finding had named it;
- a way past a fix that the bypass turn found;
- a finding the person called false: not to be reported again without another
  input, path or caller.

Evidence is withdrawn when the person takes a false positive back, or a run no
longer shows the hole; a lesson with none left is retired. Lessons are kept in
the project's cache, `lessons.jsonl`, so a repository never brings one in.

In `lessons: shadow` (the default) a run only names, under `lessons`, those it
would have told. `inject` adds at most 8 to the review's and the attack's
packet, under "Prior outcomes", as data. `off` keeps and reads none. A lesson
never changes the gate, `block_on`, the sandbox, a target or a persona's rules.

`devflow lessons adopt <id>`, on a terminal, shows a lesson, its evidence and
the last bench comparisons kept on the machine, and after your yes adds it to
its reviewer's overlay, for you to commit. No agent can: it needs your yes.

## What a headless reader may do

A reviewer or attacker devflow starts headless is there to read. Every
exploit it writes runs in the attack's sandbox, never in the reader's own
session. How firmly each CLI is held to reading depends on the CLI:

| CLI | Started with | Held by |
|---|---|---|
| Claude Code | only the Read, Grep and Glob tools (`--tools`) | devflow: it has no shell, whatever the person's settings allow |
| Codex | its `read-only` sandbox | Codex: it may run commands that read, never write or reach the network |
| Cursor | ask mode (`--mode ask`) | Cursor's own mode and the person's settings |
| Gemini | plan mode (`--approval-mode plan`) | Gemini's own mode; settings that turn plan mode off fall back to its default |
| OpenCode | nothing: it is refused as a headless reader | no mode devflow can hold it to |

So Claude Code is the reader devflow holds hardest; with Cursor and Gemini,
keep their own permission settings as tight as the session's. A diff too
long for the packet is written beside it in full, for the reader to read.

## What devflow checks in a finding

Each check is code, run on every review and attack; none asks a model.

- **The quote.** Code a finding quotes in backticks is looked for at HEAD
  (files up to 2 MB, 160 quoted lines a review, 32 files besides the
  findings' own): in the file a place just before it names
  (`` src/a.rs:12 `run(x)` ``), else in the finding's own file. One quote of its
  own file within two lines of its `line` keeps it there
  (`quote.result: found`); with none near, it is moved to where one is found
  once (`moved`, the line it said under `from`); a quote of another file
  found there is `elsewhere`. Only a finding nothing it quotes can be found
  for holds nothing (`not_found`, shown with why): invented code. More
  context than needed is never held against a finding. An attack's
  hypotheses are not checked so: their exploit is the proof.
- **Who caused it.** A reviewer says `change`: `introduced`, `reopened`,
  `exposed` or `pre_existing`. A finding said `introduced` or `reopened` on
  lines the diff does not touch is read again: `exposed` when it names a
  changed `file:line`, else `pre_existing`, and `reattributed` keeps what
  was said and why. A `pre_existing` finding holds nothing: it is known debt,
  listed in the answer's `known_debt`, apart from what this change left.
- **Confidence.** A finding said `confidence: low` is shown and holds
  nothing.
- **One finding, not two.** Two readers that quote the same line of one file,
  on one axis, for the same kind and class family, are one finding.
- **Severity floors.** A hole an exploit confirmed is never below its
  class's floor: `command-injection`, `ssti` and `authn` critical; `sqli`,
  `nosqli`, `traversal`, `ssrf`, `xxe`, `authz`, `mass-assignment`, `upload`
  and `deserialization` high. `raised` says from what and why. A floor never
  lowers a severity, and a step of a chain keeps its own: its chain carries
  the severity.
- **Pending is never clean.** While a persona has not answered, the answer's
  verdict is none and its headline says `pending`; the gate held on pending
  before, and still does.

## What confirms an exploit

A red exploit run in the sandbox confirms only when, beside it in the same
tree, its **control** passes: a test in the same file (`exploit.control.test`)
on the same path with a benign input, or its rightful owner. The control runs
only after a red exploit that failed as it said, and by its name alone: under
Jest, Vitest, pytest, PHPUnit or Pest, a `stages.attack.test` that takes the
whole file is given the runner's own name filter for it. A command devflow has
no filter for should pick `$DEVFLOW_EXPLOIT_TEST` itself. A red control means the
exploit fails for any input: the hypothesis stays `tried`, `unproven:
control`, and holds nothing. So does an exploit that names no control, but for a
hole an earlier attack confirmed, which still stands until its fix shuts it.
Proving a fix runs the control at HEAD too, once the exploit is green there: a
control that does not pass says the path is broken, not that the hole is shut.
`stages.attack.control: off` confirms on red alone, as 0.8 did. A session's own
run of an exploit (`verified`) still confirms without a control.

`devflow attack <item|range> --promote <hypothesis>` looks at the exploit
before it copies it into the repository: a host that is not a documentation
address (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`),
`localhost`, a loopback, `example.com` or a `.test`, `.example` or `.invalid`
name, and commands a test should never need (piping into a shell, `eval`,
`base64 -d`, `rm -r`, `sudo`, `chmod +x`) are listed first, and it is copied
only after the person's yes on a terminal. With no terminal it is not copied.

## A change cannot loosen its own review

The settings that guard a work item's change are compared between the
commit the item began at (where `start` found HEAD, else where HEAD left
the default branch; never a base a tool was given) and the checkout as it
stands. A change loosens its review when it:

- takes a severity out of `review.block_on`;
- takes a reviewer out of `review.reviewers` (one of two readers of the
  same persona counts);
- switches `review.scale` on, raises `small_lines`, drops a `sensitive`
  glob or switches `sinks` off;
- lowers `review.verify` (`required` → `advise` → `off`);
- switches `review.check` on, since it can take a block away;
- switches `review.knowledge` or `review.impact` off;
- moves `stages.attack.run` down `per-item` → `sensitive` → `release` →
  `off` (`release` sits below `sensitive` because only a person's call
  starts it), raises `stages.attack.rounds`, or switches
  `stages.attack.feedback`, `bypass` or `control` off;
- changes or takes out `stages.attack.test`, changes `stages.attack.sandbox`
  or `stages.attack.image`, or changes a file of the repository that command
  names: they decide what a proof shows. Setting the command first is not
  loosening;
- lowers `review.coverage` or `stages.attack.coverage` (`enforce` → `shadow`
  → `off`);
- takes a line out of a rubric (`rubrics/*.json`), or removes the file;
- takes coverage out of a reviewer's overlay (`reviewers/*.overlay.md`), or
  removes the file. An overlay rewritten for clarity loses none while it names
  every path and piece of code it did, states as many rules, says at least half
  the words of each line it replaced, and gains no word that excuses or
  conditions one (`unless`, `not`, `only`…);
- takes a line out of the threat model's `Wanted` or `Validation` section,
  or adds one to `Not wanted`. A threat model without those headings is
  free text, and nothing in it is guarded.

Adding never loosens: a severity, a reviewer, a glob, a line anywhere. Such
a change is read as it stands, at once.

A change that loosens anything is reviewed, attacked and gated on what its
BASE says for each of those settings, and on the BASE's copy of each file it
loosened; the review's and the attack's answers carry `loosened` with what
and from which commit. Everything else (checks, the exploit command, the
sandbox, targets) is read as it stands. The gate holds the item, with
everything else green, until the person runs `devflow config confirm <item>`
on a terminal: it shows what is loosened, asks, and keeps the yes outside the
checkout (`consent.json`) with who git says they are and when, by a digest of
the settings it was given for. A change to any guarding setting after the
yes asks again. The confirmed item is still read on its BASE's settings; the
new ones govern the next item. How the exploits run is the exception: once
confirmed, the item's own command, sandbox and image are the ones used.

Where the BASE has no devflow.yaml, devflow is being switched on by the
change itself: there is no review to loosen and nothing is asked. A review
or an attack without an item (a range, a pull request, a worktree, a
surface) reads the person's own checkout, which the change it reads cannot
edit, and is never held. At most 64 guarding files of 64 KB are compared on
each side; the confirmation says how many were left out.

## Coverage

devflow counts the risky spots of a change and says which were looked at.
Each is a **cell**: a surface, a class of hole and, for `authz`, `authn` and
`mass-assignment`, one of the project's roles. Code seeds them, never a
model:

- each changed hunk with an added line that reaches a sink, asked for the
  sink's class (a query for `sqli`, a command for `command-injection`, a path
  for `traversal`, a URL for `ssrf`, a deserializer for `deserialization`,
  markup for `xss` or `ssti`, a cipher or a credential for `crypto` or
  `secrets`);
- a work item that names an abuse case or lists a sensitive file, asked for
  `authz` and `authn`;
- each changed file the threat model names, by a `paths:` glob under
  `Surfaces` or by its path under a heading that says boundary, asked for the
  same two.

The criteria and the repository's rules are not cells: the gate already
proves each criterion.

A cell is **mandatory** when its class can reach a severity in
`review.block_on`. It closes only on something devflow checked:

| State | What closes it |
|---|---|
| `vulnerable` | a confirmed hypothesis, or a finding that blocks and whose quote is at HEAD, on that surface and class |
| `clean` | an exploit that ran green and names a control file at HEAD; or, where no attack is set up or the class stays below `high`, a reader's `no_issue_found` with a line of the surface quoted as it is at HEAD |
| `not_applicable` | a reason of at least 20 characters |
| `waived` | the person, on a terminal |
| `stalled` | nothing: two attacks left it open, so no later one is given it |
| `open` | anything else |

A cell asked of a role closes only on a hole or a control that names that
role. A change with no such spot has no cell and says nothing.

The packet of a change that has cells lists them (at most 40, the least
tried first), and the reader of the security axis and each attacker may
answer:

- `coverage`: per cell, `reported`, `no_issue_found`, `not_applicable` or
  `needs_follow_up`, with its evidence. A word of a cell the packet did not
  list is dropped, and said. One reader asking for more leaves the cell open
  whatever another says.
- `not_reviewed`: what it did not read. Its word closes no cell there, and
  the review's comment and the attack's report name the place.
- `debrief`: at most 3 claims it found false, and 5 places to look next. Each
  of those that is a file at HEAD is a cell of the item's next attack, never
  mandatory.

An attack also keeps, per cell, the exploits that ran on it and their class.

The cells are kept in the run's `coverage.json`
(`flow/schemas/devflow-coverage.schema.json`), at most 60 mandatory and 200
in all; the line says how many more there were. The review's comment and
answer and the attack's report carry one line, `12 cells: 9 clean, 1
vulnerable, 2 open`, and the attack's report names the mandatory ones still
open. A later attack on the item counts how many attacks left each open.

`review.coverage` and `stages.attack.coverage` are `shadow` unless set:
reported, holding nothing, no model call added. The gate's answer then says in
`would_hold` what `enforce` would hold. `off` counts none.

With `enforce`, the gate holds the item while a mandatory cell is open, in one
line that names ten and counts the rest. The gate seeds the whole change's
cells anew and takes each as the item's newest review and attack left it.
Stalled cells are a line of their own, one list for the person to decide. They
let the item be done without some with:

```sh
devflow coverage waive <item> <cell>... --reason "<why, in 20 characters or more>"
```

It shows the cells, asks on a terminal, and keeps the yes outside the checkout
(`consent.json`). A waiver lapses when a file of its cell changes. The gate is
the only thing coverage holds: a range, a worktree or a surface has none, and
its cells are only reported.

## The attack stage

The attack reads the change as `devflow-security` told to prove each risk
instead of listing it. It starts from the threat model, tries to exploit
each trust boundary, and answers with hypotheses. Each one is `tried` with an
exploit test that fails while the hole is there and passes once it is fixed,
or `refuted`, or `not_run`, with its reason. devflow runs each exploit in a
sandbox: one that fails there is `confirmed`, one that passes is `refuted`.
Each attacker then answers once more to what the sandbox showed of its own
exploits (see "The second turn").

- **When it runs** (`stages.attack.run`; `review.attack` is its older name
  and still reads, but a devflow.yaml says it once):

  | Value | Runs |
  |---|---|
  | `sensitive` | after a review whose diff `review.scale` does not call small (past `small_lines`, touching a sensitive path, or adding a line that reaches a sink); what `devflow setup` writes for a new project, and a stage named with no `run` |
  | `per-item` | after every review, and again on each change made since |
  | `release` | only when asked by name, once for a release |
  | `off` | never; what a devflow.yaml that names no attack stage has, as 0.5.x did |

- **Model:** `large` unless `stages.attack.model` says another tier or a
  model id, on the first reviewer's CLI. `stages.attack.attackers` declares
  up to four attackers instead (see "Several attackers").
- **How it is asked for:** the `attack` tool on a work item, after its
  review, or `devflow attack <item>` in a terminal. `attack` with `base` and
  `head` and no item attacks a range (see "A retro of code in production"),
  and `attack` with `surface` attacks code as it stands (see "A surface,
  with no diff").
- **What it keeps:** `attack.json` in a run of the item, each exploit's code
  in the run's `exploits/` folder, never the checkout, and the reports below.
- **What holds the item:** where the attack is due, the gate waits for one to
  have read the change (see "Rounds"). An attack that failed to run holds
  the item until it runs again. A hypothesis the sandbox confirmed,
  with its severity in `review.block_on`, holds the item until it is proven:
  `attack` with `run` and `prove` (or `devflow attack <item> --prove <run>`)
  runs its exploit again at the commit it was confirmed on, where it must
  fail, and at HEAD, where it must pass. A hypothesis the session confirmed
  (`verified`) at `block_on` holds the item until its exploit test is green
  in the newest
  evidence, and stays green from then on. A hypothesis no run confirmed is
  followed up and holds nothing. A hole confirmed below `block_on` is
  **pending**: listed in the gate, on the item and in the report, it holds
  nothing and asks for no other attack.

```yaml
# devflow.yaml, version 2
stages:
  - uses: builtin/review
  - uses: builtin/attack
    run: sensitive
    model: large
    test: sh scripts/run-exploit.sh   # runs one exploit, given $DEVFLOW_EXPLOIT
    sandbox: auto                      # auto, bwrap, docker or off
    concurrency: 1                     # attackers at once, when several are declared
    rounds: 3                          # attacks in a row that leave a hole open before the person decides
    feedback: on                       # on or off: the attackers' second turn
    bypass: on                         # on or off: a proven fix attacked once more
    defender: off                      # on or off: a confirmed hole gets a patch to read, never applied
```

```sh
devflow config set stages.attack.run per-item
devflow config set stages.attack.run off   # as a file that names no attack stage has it
```

### Asked once, by the attack itself

No terminal command is needed to start attacking. When the agent calls the
`attack` tool and something only the person gives is missing, devflow asks
the person **one** question through the client (MCP's
`elicitation/create`), as short as it can be. What devflow found is said in
its text and written on a yes:

- devflow switched on here (the recommended setup written where there is no
  devflow.yaml, and the attack stage on for attacks asked by name where it
  is off);
- the exploit test command, from the project's runner: `npx jest
  "$DEVFLOW_EXPLOIT"`, `vitest run`, `bun test`, `cargo test --test`,
  `go test -run`, `pytest`, `phpunit`, `pest`;
- the docker image for that runner (`node:22`; `oven/bun:1`, or the version
  `packageManager`, `.bun-version` or `engines` pins; `rust:1`, or the version a
  `rust-toolchain` pins; `golang:1`; `python:3.N`, the version the
  project's venv was made with; `composer:2` for PHP, since the official
  `php` image has no `mbstring`, which PHPUnit and Pest need), when docker
  is here;
- where the exploits run: docker, bwrap, or nowhere here, with no network.

A field is asked only for what has no safe default: the command when no
runner devflow knows was found, the image when docker is the sandbox and
none was found, and the listed targets, with what each resolves to, which
start unticked. Most often there is no field, and the question is its text
with Accept and Decline. No budget is asked: devflow measures an attack by
time, tokens and outcome, never by dollars, and an attacker's turn is held
by its timeout alone.

On a yes devflow edits devflow.yaml in place, keeping what devpit or the
person wrote and their comments (a file that names the attack by its older
name, `review.attack`, gets it as a stage, the rest untouched), switches
itself on for the project on this machine, and runs the attack in the same
call. A no, or a dismissed question, writes nothing and the attack does not
run. Once answered, a part is not asked again through the client; a new
target list is.

The `setup` tool asks the same way. Once it wrote the files the person said
yes to in the chat, and devflow is not on here, it asks **one** question,
Accept or Decline: a yes switches devflow on in the project on this machine
and, when the file has the attack stage on, writes the exploit test command
and the image devflow found. It turns no stage on, asks no field and allows
no target: those stay the attack's question. A no, or a dismissed question,
leaves the files written and devflow off, and the answer says so. What no
yes could write, a command where no runner devflow knows was found, is in
the answer's `open` with the `devflow setup --attack --test` line that
sets it, as the terminal says it.

Only the person consents:

- Only the client's reply to the question devflow sent counts. A tool's
  arguments, an environment variable, the model's text and a reply devflow
  never asked for are never read as a yes. Each question goes out under an
  id no one can know before it is sent, so a reply written ahead answers
  nothing.
- On the command line, the yes is the person's on a terminal, or an agent's
  `--yes`, for when the person asked for it in that conversation ([what it
  covers](#--yes-an-agents-at-the-persons-request)).
- A no stands for five minutes in the session: the agent cannot ask again
  and again until the person gives in.
- The answer travels on the client's line to devflow, as a terminal's yes
  travels on its keyboard. An agent with an unrestricted shell could start
  `devflow mcp` itself and answer its own question, as it could drive
  `devflow config set` through a pseudo-terminal: devflow cannot tell a
  person from a program that speaks for them. Keep such an agent's shell
  sandboxed, or have the agent ask before it runs devflow by hand.
- Each yes is kept in `consent.json` with how it came (`elicitation`,
  `terminal` or `agent`), when, and what it was asked for; `status` shows them.
- A linked worktree of a repository (git's common folder is not its own)
  takes the decisions of the repository's main checkout where it has none
  of its own: the switch, Decisions' enforce, the targets and stack
  confirmed, the parts of the attack's question answered. Its own yes or no
  stands over them, and `doctor` says which one stands. Its devflow folder
  may be a symlink to the same folder of that main checkout (`.devpit`,
  `.devpit/devflow` or `.devflow`), since git keeps it out of every
  worktree: read and written through, said as the worktree's own. Any other
  path that leads out of the project is refused, the main checkout's other
  files, another repository's folder, and a main checkout's folder that is
  itself a link out included. The main checkout is read from what git
  writes in the worktree (its `.git` file, the `commondir` it names, and the
  `gitdir` that names the worktree back), never from a command. Keep the
  link out of git: `.devpit` in `.gitignore` without a trailing slash, which
  ignores a link too.
- Where the client cannot ask, the `setup` tool answers with one command
  for the person, `devflow setup`, which does it all on a terminal: its one
  yes to the switch also writes the exploit test command and the image
  devflow found for an attack stage the file has on, said before it is
  asked, with a second yes only for targets. What it did not find it names
  with the command that sets it. The attack answers with a command of its
  own, `devflow setup --attack`: only the attack's question, asked again
  whatever was answered before, which also turns the stage on where it is
  off:

```sh
devflow setup                                # set up, switched on, the attack ready: one yes
devflow setup --attack                       # the attack's question again: what was found, shown, one yes
devflow setup --attack --test 'sh scripts/run-exploit.sh'   # your command over the one found
```

`--test` and `--image` always count. While its field is not set, each
answers in place of what was found. Over a field set to something else,
each is asked as one question, "replace <old> with <new>?"; with nobody
to ask, it is refused with the `devflow config set stages.attack.test` or
`stages.attack.image` line that sets it, and nothing is written.

devpit's `enabled: true` is devpit's own switch, written by the person's
click in its app; devflow keeps its own switch for the project on this
machine, and `devflow doctor` says which one is off.

### `--yes`: an agent's, at the person's request

`devflow setup`, `devflow setup --attack`, `devflow config set` and `devflow
stage confirm` take `--yes`, for an agent the person asked to do it. It is
said on each command: no environment variable, no file and no tool's argument
turns it on, and without it, with no terminal, everything is refused. What is
accepted is shown, each thing on its own (the exact exploit command, the
image, where the exploits run, the switch), and each yes is kept with `by:
agent`.

It is a flag an agent types, so it proves nothing about the person: it
records who accepted. These it never accepts:

- what lets a hole or a gate give way: `attack --continue`, `config confirm`
  and `coverage waive` take no `--yes`, and `config set` refuses a change that
  loosens the review, drops or edits a check, takes an approval or a stage
  away, switches devflow off, or changes a setting devflow cannot tell is
  harmless;
- another exploit command, image or sandbox in place of the one set, since it
  decides what a proof shows;
- a target that is not loopback by every address it resolves to, and
  `security.stack`;
- the key of Decisions, and `decisions.mode: enforce`.

`config set` refuses those whole. `setup` applies the rest and lists them
under "Not accepted with --yes", each with the command the person runs on a
terminal.

### Targets: what an attack may reach

By default an attack reaches nothing but the checkout: its own tests and a
throwaway test. To let it send requests to the project's own running
instances, list them in `security.targets`:

```sh
devflow config set security.targets '["http://localhost:8080"]'
```

- Only loopback, `localhost`, `host.docker.internal` and a docker service's
  one-label name are accepted. Every address a name resolves to must be this
  machine's or a private network's; a cloud's metadata address never is.
- A target is in force only after the person confirmed it: **on a
  terminal** with `devflow config set security.targets` (or `devflow setup
  --attack`), or by ticking it in the question the attack asks them through
  the client, which shows the same addresses. An agent's `--yes` confirms
  only a loopback one. The MCP `set` and `setup`
  tools refuse any `security` path, and a devflow.yaml an agent edited is
  not the person's yes.
- The addresses a name resolves to when the person confirms it are kept with
  the yes (`consent.json`). A later answer of the resolver that leads
  anywhere else takes the target out of force, as does a name confirmed
  before devflow kept them: running the same `devflow config set` again
  shows where it resolves now and asks again. Every name is resolved at
  once, under one deadline of a few seconds.
- The targets in force reach checks and readers only as
  `DEVFLOW_SECURITY_TARGETS`. A PoC run recorded against any other target is
  refused.

### What it never does

- Send a request to a third party's host, or to a cloud's metadata service.
- Work around a model's refusal: no retry with another prompt, and no weaker
  model or other agent in its place.
- Publish anything: hypotheses, reports and issue drafts stay in the run's
  files until the person acts.

### On its own, with no devflow.yaml

A range (`attack` with `base` and `head`, `devflow attack --range A..B`) or
a surface (`surface`, `devflow attack --surface <path>...`) needs none of
the flow: no devflow.yaml, no switch, no brief, plan, work item or gate.
Where devflow is not on in the project (it has no devflow.yaml, or one the
person never switched on, or one that says `enabled: false`), such an
attack asks nothing and runs on its own:

- on the person's own layer over the defaults
  (`$XDG_CONFIG_HOME/devflow/devflow.yaml`), never on the project's file: a
  devflow.yaml the person has not switched on is somebody else's until they
  do, and its exploit command, image and sandbox choice are not read;
- with the exploit test command and the docker image devflow detects from
  the project's runner, where the person's layer names none. With no runner
  devflow knows, or no sandbox here, the exploits wait for the session, as
  always;
- with no target in force: a target is the project's to list and the
  person's to confirm;
- writing nothing in the repository. The run and its exploits are in the
  vault, its numbers in devflow's cache beside it, and no consent is kept.
  `devflow status --attack` counts the project's own ledger, so it says
  nothing of these runs.

The answer says so in `on_its_own`. A devflow.yaml that does not read is
said, never passed over. An item's attack still wants devflow switched on,
and asks as above. Where devflow is on, a range and a surface run as the
project's file says, and ask what it lacks. A review without an item runs
the same way: `review` with `pr`, `base` and `head`, or `path`.

## A retro of code in production

A range already merged can be reviewed for security alone: `review` with
`base`, `head`, `mode: "retro"` and `axes: ["security"]`. Only the security
reviewer reads it. The exploit tests that prove its findings are written to a
vault, a folder in devflow's cache outside the repository, and its report
says each finding confirmed, not confirmed or not run, with where its exploit
is. A retro is never held: what would have held it is followed up, and each
medium or worse defect carries `impact`, the read-only query that shows what
it touched since the deploy.

An attack on a range (`attack` with `base` and `head`, no item) keeps its run
and exploits in the same vault, and its numbers go to the project's ledger
like any other. `devflow attack <range> --promote <hypothesis> --run
<run>` copies one exploit into the repository at its own path once its fix
lands, refusing a path that leads out of it (before 0.7.0 it was
`devflow attack promote <range> <hypothesis>`). devflow refuses a vault that
would resolve inside the checkout before it makes any folder of it.

## A surface, with no diff

Code nobody is changing can be attacked as it stands: `attack` with
`surface`, a list of 1 to 20 files or folders of the repository, or
`devflow attack --surface <path>...`, which runs headless and exits as
`--range` does in CI. The files git keeps under those paths at HEAD are the
scope, at most 200, and the attacker is told there is no change to read.
Each path is named from the repository's top and refused, before any
attacker is called, when it is absolute, climbs with `..`, is hidden
(`.git`, devflow's folder, a dotfile), leads through a link or out of the
repository, or holds no file git keeps; a hidden file or a link under a
folder is left out of the scope, and so is a file whose name holds a line
break or a control character, which would read as lines of the prompt: the
answer's `left_out` says how many. The attacker gets the files' names
fenced, as data. Its run and exploits stay in the vault,
under `surface-<hash of its paths>-<head>`: the same paths attacked at a
newer HEAD that holds this one run again what it left open, and no other
surface's, range's or item's runs are read. Its `mode` is `surface`, it runs
on `asked`, and what it confirms is followed up, never held, as a retro's
is; a variant found under its paths is in scope, one elsewhere is followed
up apart, said outside the surface where an item's would be outside the
diff. `verified` goes with the same `surface` and its `run`; there is no
fix to prove. Once HEAD moved past the run's, `verified` is refused with the
run's head and HEAD's, saying to attack the surface again at this HEAD or to
check out the run's head to record what its exploits showed. The answer
names the surface as its runs are kept (`attacked`), and `devflow attack
<that name> --promote <hypothesis> --run <run>` copies one exploit into the
repository once its fix lands, as for a range.

## The second turn

An attacker writes its exploits blind: it runs nothing. So once the sandbox
ran them, each attacker whose exploit was not confirmed there (it passed,
it went red another way than it said, or its environment or build stopped
it), or whose hole the sandbox confirmed (see "Same cause elsewhere"), is
given one more turn, on the same agent and model. A run whose sandbox
could not start (docker's own error, exit 125, such as an image it cannot
pull) ran no test: it is not run, "the sandbox could not start its
container" with docker's line, and earns no turn. Docker's line is read
from its stderr alone, never the test's stdout; since a container's
stderr reaches docker's, it may still be the test's own, so it is kept
redacted as a run's output is, with a space for each control character.
So is a proof's side that could not start, on the attack tool's `prove`;
the engine's bare `attack::prove` and `attack::prove_into`, given no
redaction, only put a space for each control character. The turn gives the same packet
and persona, then each of those hypotheses with its exploit as written,
how its run ended in devflow's words, and the end of what the run printed.
What a run printed is the output of the code under test, so it is given as
data, under a fence longer than any run of backticks in it, and devflow
reads no status from it. The attacker answers each one way of three:

- **rewrite its exploit**, when the test was wrong and the hole may still be
  there. The new exploit is read as the first was (its path inside the
  repository, its `fails_with`), takes its place and runs again. The
  attacker has now seen a run, so its words are held to more: it keeps the
  first's, when its new code's own assertion says them, or says a marker of
  its own with the code changed. Words the first run already printed (all
  of it, not only the end shown), words another run shown in the same turn
  printed, none at all, or new words on the same code are refused, since
  they would make a failure already seen the proof. A variant, and a
  bypass of a proven fix, keeps its hole's words by the same rule. The hypothesis says `round: 2` and keeps
  the first try under `tries`: how its
  run ended, and its code in the run's `exploits/<id>.try-1/`. The next
  attack runs again the one that stands.
- **name the control that stops it**, for an exploit whose run ended green:
  the hypothesis, `refuted` by that run, gains its `control` and why in the
  attacker's words, kept in attack.json only. The answer refutes nothing by
  itself: a control named for a run that did not end green (red another
  way, stopped by its environment or build) is dropped, and the hypothesis
  holds what it held. A refutation that names no control changes nothing.
  A control counts only when it names a file at HEAD, of the checkout or,
  as `<repository>/<path>`, of a repository of the flow it was given (see
  "A flow across repositories"), the file with a `:line`, a symbol or an
  anchor after it if said; one that names none is kept apart as
  `control_said` and is no control named, in either turn. A control said
  in the first turn beside an exploit not run yet is dropped: it was named
  for no run.
- **leave it**: it stays as its run left it.

Nothing else of a hypothesis changes, and no new hypothesis is taken in
this turn but a variant of a hole the attacker confirmed: an answer for one
the attacker was not shown is dropped, and counted. A hypothesis several attackers found is shown only to the one
whose exploit ran. There is one second turn, never a third. With no sandbox
(the session runs the exploits) there is none: what the session's runs show
is its own to act on. An attacker that fails, refuses or runs out of time
in its second turn leaves the first round as it was, saying why under its
`feedback`; devflow asks nobody in its place.

attack.json's `feedback` counts the hypotheses shown again (`asked`) and
what came of them: `rewritten`, `controls_named`, `left`, and the answers
`dropped`. Each attacker says its `turns`, 1 or 2, and keeps its second
turn apart under `feedback`: its `result` (`answered` or `not_run`, with
why), how many it was `asked` of, why each answer dropped was
(`dropped_why`), and its time and tokens, which are also added to the
attacker's own.
`stages.attack.feedback: off` switches the second turn off, the hunt for
variants with it:

```sh
devflow config set stages.attack.feedback off
```

### Same cause elsewhere

A hole the sandbox confirmed is rarely the only one: the same unchecked
call or hand-kept list is often used elsewhere. So the second turn also
lists to each attacker the holes of its own the sandbox confirmed, by id,
title, file, line, class, cause and root, as data, and asks it to look for
the same cause at the same kind of place elsewhere in the repository,
outside the diff. Each variant it finds is a new hypothesis with an
exploit, naming the hole in `variant_of` and keeping its cause.

devflow takes a variant only of a hole that attacker had confirmed in the
first round (one of another attacker's, or of a hole not confirmed, is
dropped and counted), read as a first answer is: its file and its
exploit's path inside the repository, its file at HEAD, and its words held
as a rewritten exploit's are. One at a place a hypothesis of the run
already holds is dropped, and a run takes at most 10. Each is numbered
after the run's hypotheses (`round: 2`) and runs in the sandbox like any
exploit.

A variant in a file the diff touches is an ordinary hypothesis that names
its hole, and holds the item as any does. One outside the diff says
`outside_diff: true`: the item did not bring it, so it is reported and
followed up apart, and never holds the item. Confirmed, it does not change
the verdict, needs no proof at the gate, is no exploit the item must keep
green, fails no `devflow attack` CI run, and is not run again or carried
by the item's next attack; stopped by its environment, it holds nothing
either. The reports list each variant under its hole ("Same cause
elsewhere": its id, file and line, how it ended, and whether it is outside
the diff), attack-report.json gives each hypothesis `variant_of` and
`outside_diff`, and the SARIF puts a confirmed one at its place with
`variantOf` and `outsideDiff` properties. attack.json's `exploits` says
such a one is `held_by: followed_up`.

attack.json's `feedback` then also counts the holes `hunted` and the
`variants` taken in; each attacker's `feedback` says its own.

## Rounds

An item is attacked whole once. After that the attack goes by what changed:

1. **The fixes are proven first**, every one of the last run together. While
   one does not hold, or the attacker gets past it, no attack is run.
2. **Then only what no attack read is attacked**: the diff from where the
   last attack ended, and, as leads, the code that calls it and that it
   calls. The answer's `since` names the run it goes on from and the files.
3. **When nothing changed, nobody is asked.** An attack that failed, was cut
   short, or left exploits not run is still made again. `whole: true`
   (`devflow attack <item> --whole`) attacks all of it again and counts as
   any round.

One synthetic `per-item` item, two holes and a first fix that shuts only one
of them, driven to its gate as the skills of each version say
(`the_same_item_takes_fewer_attacks_and_suites.rs`):

| | 0.13.0 | 0.14.1 |
|---|---|---|
| Attacks of the whole change | 3 | 1 |
| Attacks of only what changed | none | 1 |
| Turns to get past a fix | 1 | 2 |
| Runs of the whole suite | 4 | 2 |

What this gives up: a narrow attack does not go back to look for holes in
code already attacked, beyond running again every hole found there. A
release's range is always attacked whole.

What the gate promises, by `stages.attack.run`:

- `per-item`: code no attack read never passes;
- `sensitive`: what passes unread is only what would not have made the first
  attack due. It is measured together, from the last attack, so small
  changes add up.

The attacks are followed by content, not by date: one from where the item
began, then each from where a followed one ended. An attack given a `base` of
its own counts only when it starts at one of those, and one no attacker
answered, or that holds no hypothesis, counts never: its verdict is
`inconclusive`, `status` says the attack did not run, and the gate asks for it
again, also when an older devflow kept it as `approve`. A commit amended or rebased asks for what its content
changed; uncommitted code committed as it was attacked asks for nothing. With
`sensitive`, what a merge brings from the default branch (origin's, or the
local one where there is no origin) as it is there makes no attack due; a
file the item had changed, or one the merge resolved by hand, does. A narrow
attack counts only by its copy kept outside the checkout; where that copy
cannot be kept, the whole change is attacked. Where an item began and what
its attacks found are read from there too: a report, or a start, changed or
taken away in the checkout changes nothing, and a run without a copy does
not count. An item attacked on another machine, or whose copies were
cleared with devflow's cache, is attacked once more; the gate says why. An item whose HEAD no longer shares history with
its start is held. A
file git does not track is no part of the change: with `per-item` one written
since the attack holds the item, an older one is read once it is committed.

An attack that left a hypothesis at `block_on` not run is `unproven`: nothing
shows its hole, and nothing shows it is not there. It approves nothing, lists
each under `unrun`, and the gate names them until a run settles each. A green
run that skipped the exploit's own test, or whose whole file skipped one,
refutes nothing.

A proof speaks for the code it ran at. When that code changes, the hole is
proven again before anything else, in the run that holds it.

A **round** is an attack that ends with a hole open at `block_on`, or a proof
whose fix does not hold or is got past. After `stages.attack.rounds` in a row
(3 unless said, 1 to 10) the item stops: the gate holds it, `next` says it is
blocked, and no attacker is asked, for a proof either. A clean attack ends
the row. Reports kept before rounds were counted count none.

Then the person decides. devflow asks them through the client when the attack
is called, or they run `devflow attack <item> --continue` on a terminal: both
show what is open, and a yes grants as many rounds again. It accepts no hole:
each still holds the item until its fix is proven. The yes is kept outside
the checkout (`consent.json`), and raising `rounds` in the item's own change
is held as any change that loosens its review.

devflow's own Stop hook asks nothing of the reviewers and attackers devflow
starts (they run with `DEVFLOW_READER=1`): the gate is the working session's.
The variable silences devflow's hooks in any session that has it, as a CLI's
own settings can; the gate, and `finish` with it, hold whatever it says.

The agent is told to stop and call the person, never the command. That is no
barrier by itself: the terminal's yes is the one described in "Only the
person consents", with the same limit. An agent with an unrestricted shell
can drive the command through a pseudo-terminal, or edit `consent.json` or
the kept copies, and devflow cannot tell. Keep its shell sandboxed.

What the gate does not see, with such a shell or without:

- what the exploit command runs beyond the files it names (a runner's own
  settings, a dependency) is read as the change has it;
- a file `.gitattributes` calls binary, or marks `-diff`, is named to the
  attacker without its text;
- code hidden in no commit (`--assume-unchanged`, an ignored file) is not
  in the change, and what is committed under devflow's own records
  (`.devflow/work`, `.devflow/runs`) is not read as code;
- with `sensitive`, a branch moved by hand to stand for the default one
  passes what it holds as brought by a merge;
- the same work under another item's id starts its own rounds.

## A fix attacked again

A proof shows a hole red at its base and green at HEAD, but a fix that
stops the exploit it was shown may not stop the next one. So once a proof
shows holes at `block_on` shut, the first declared attacker, on its model,
is given one more turn: the fix (the diff from the commit the first of them
was confirmed on to HEAD, fenced and cut as the review's diff is) and each
hole it shut, by id, title, place, class, cause and root, with its
exploit's code, all as data, and asked to get past it: another encoding,
another entry point to the same root, a case the new check does not cover.
Each bypass is a hypothesis with an exploit naming its hole in `bypass_of`,
read as a variant is: of a hole listed, its file and its exploit's path in
the repository, not its hole's very exploit, and its words held as a
rewrite's are against all its hole's runs printed. A proof takes at most
10.

Each runs at HEAD in the sandbox. One red as it said is appended to the
run's hypotheses, confirmed, with `bypass_of`, `from: bypass`, its own id
and its exploit kept, and `confirmed_at` the HEAD it ran at: it holds the
item as any sandbox-confirmed hole at its severity, never below its hole's,
until its own fix is proven from that HEAD (on the stack when it ran
there). One that runs green is counted only. The hole's
proof keeps `bypass`: how many were `tried` and `confirmed`, `ran_at`,
`head`, and its `result`: `passed` when one got past, `held` when none did
(an empty answer, the fix removing the cause, is that), or `not_run` with
why (every bypass written of it dropped is that). The `attack` answer names
each bypass confirmed under `bypasses`, with the next step: fix it, commit,
prove the run again. A proof at a HEAD whose fix was already attacked asks
nothing again; a turn that never started there (the fix's diff unread) is
said `asked: false`, and the next proof at that HEAD asks it.

The turn is held by its timeout alone. Its time and tokens are added to
that attacker's, kept apart under its `bypass`, and the run's line in the
ledger is written again. A turn that fails, refuses or runs out
leaves the proof as it stood, its `bypass` `not_run` with why, and the gate
holds nothing for it; devflow asks nobody in its place.
`stages.attack.bypass: off` switches it off:

```sh
devflow config set stages.attack.bypass off
```

## The defender's patch

With `stages.attack.defender: on` (`off` by default), an attack ends with one
more turn, by a reader that only defends. It is given each hole the sandbox
confirmed at `block_on` with its control green, those of one root and cause
together (at most 5 groups), with their exploits, and asked for the patch that
shuts the cause where it is at fault, not the exploit's own input. When the
hole leaves no security record, the same patch adds one.

devflow never applies a patch. It checks that the patch is a unified diff of at
most 64 KB and 20 files, that every path is in the repository and none in git's
own folder, that it makes no link, submodule or binary, and that git would
apply it at HEAD (`git apply --check`). One that passes is kept in the run as
`defense/<id>.patch`; one that does not is `refused`, with why. The `attack`
answer lists them under `defense`. The session reads each, takes what holds,
commits and calls prove, whose bypass turn attacks the fix as any other.

The turn runs on the first attacker's agent, and on its model unless
`defender: { model: … }` names another; its time and tokens are that
attacker's, kept apart under its `defender`. One that fails or refuses leaves
the attack as it stood.

```sh
devflow config set stages.attack.defender on
```

## Holes that chain

Two small holes may together reach what neither does alone: one lets in
what another reads, one's output is the next one's input. The attacker
writes such a path as one more hypothesis: its `severity` what the chain
reaches, its exploit doing the whole path, its file and line where the
path ends, and `chain` the ids of its steps in the same answer, each
still a hypothesis of its own.

devflow keeps a chain of 2 to 5 other hypotheses of that answer, by the
ids it gave them: one its attacker numbered its own way, merged into
another attacker's hypothesis, or numbered again once a refutation named
again is left out is followed to its id. A step named twice is one step.
A chain that names itself, an id its answer does not hold, a chain (two
naming each other among them), fewer than two steps or more than five
keeps none, and so does one a step of which left the run (refuted before,
or taken in by a hole run again); each says why in `chain_dropped`, in
devflow's words. Only a first answer names a chain: a variant of the
second turn, a bypass, or a chain run again in a later run (its steps
were that run's ids) carries none; one run again is still a chain, said
by `again.was_chain`.

A chain is confirmed only by its own exploit's run, never by its steps':
steps confirmed leave it as it ran, and a chain whose own exploit ran red
as it said stays confirmed though its steps were refuted since. Its
severity holds the item as any hypothesis's does. A chain and a hole are
never one hole, however near: another attacker's hole at its place, a
hole run again or carried there never takes it in, nor does it take in
any of them or a variant there, and a chain run again beside its last
step stays apart at its own severity. Two attackers' chains at one place
are one, the one that stands naming its own steps. attack.json keeps `chain` on the hypothesis; attack-report.json
gives each hypothesis its `chain` and `chain_dropped` and lists `chains`
(each one's id, severity and status, and each step's id, class, file and
line), and the markdown gives each one line under "Chains". A chain run
again is listed there too, with no steps and the run they were of
(`chain_from` on the hypothesis, `from` in `chains`), never as a hole.

## How to read the hypotheses

| Status | Means | Effect |
|---|---|---|
| `confirmed` | the exploit test failed as the hypothesis said, in the sandbox or in the session's recorded run | holds the item when its severity is in `block_on`, until proven; its test must then stay green. Below `block_on` it is pending: listed, and holds nothing |
| `confirmed`, `outside_diff: true` | a variant of a confirmed hole, found outside the diff, its exploit red as it said | holds nothing: reported under its hole and followed up apart |
| `refuted` | the exploit ran and the hole is not there, or the attacker found the control that stops it | holds nothing; not tried again while no code in its path changed (`refuted_before`) |
| `confirmed`, `bypass_of` | a way past a proven fix, its exploit red at HEAD as it said | holds the item as any sandbox-confirmed hole at its severity, never below its hole's, until its own fix is proven |
| `confirmed`, `chain` | holes that together reach what none does alone, its own exploit red as it said | holds the item at its own severity, what the chain reaches, whatever its steps' runs showed |
| `refuted`, `refutation: shut` | a hole an earlier run confirmed, its exploit run again green since: its fix shut it | holds nothing; listed to the next attack under "Shut before", never as not reproduced |
| `refuted`, `refutation: shut`, `again.by: sandbox` | a hole the sandbox confirmed, run again green since: fixed, and called shut only once proven | holds the item at the severity it was confirmed at, as before its fix, until `prove` shows it red at the commit it was confirmed on and green at HEAD, with the bypass turn; the reports say "fixed, run prove to call it shut", and the next attack runs it again until then. A proof the earlier run kept stands for it at the HEAD that proof ran at only: after a change, the next attack runs it again and holds the item until it is proven at the new HEAD. It is run again from the run that confirmed it, so both hold only while that run is among the item's eight newest attacks, the earlier runs an attack reads: past them, it is no longer run again nor held, proven or not |
| `refuted`, `refutation: run` | not reproduced: the exploit ran green and no control that stops it was named | holds nothing, its severity at `info` with its estimate apart; listed to the next attack under "Not reproduced before", to try another way, never as refuted before |
| `tried` | an exploit test is written but no sandbox ran it, with why | followed up: the session runs it and records it with `run` and `verified` |
| `not_run` | the attacker could not try it here, with why (no target, a destructive step) | followed up, holds nothing |

A refuted hypothesis says what refuted it in `refutation`: `control`, a
control named (after a green run, or the attacker reading the code),
`shut`, a hole confirmed before whose exploit ran green since, or `run`, a
green run alone. The reports list the last kind apart as not reproduced,
with its estimated severity, and count it as `not_reproduced` (also in the
ledger's metrics); a shut one is counted as `shut` and said shut, never
not reproduced, and so is a report older than the word. A proven hole says
it too, beside its proof: shut once red at its base and green at HEAD,
held against the bypasses tried when none got past its fix, or how many
did. attack-report.json gives each hypothesis its `refutation`, its
`round`, its earlier `tries` (each round's result), `bypass_of` and its
proof's `bypass` (`tried`, `confirmed`, `result`), and the second turns'
`feedback` counts.

The `attack` answer lists a variant outside the diff apart, under
`outside_diff`, never among the `tried` the session is asked to run and
keep green, and the item's comment says of each that it is followed up
apart and holds nothing.

Each run of an exploit is kept on its hypothesis as `verified`: its
result, who ran it (`sandbox` or `session`), the test and the path it ran,
and the evidence. attack.json's `exploits` lists every confirmed exploit
test, each with what holds it: `evidence` when the session confirmed it
(it must be green in the newest run from then on), `proof` when the
sandbox did (its proof closes it: red at its base, green at HEAD).
attack-report.json lists them too, by id, file, line, who ran each and
what holds it; the test's name is the attack's own words and stays in
attack.json.

An exploit asserts what the code does, never how long it takes: for a
denial of service, the attacker is asked to count what the code does (the
steps it runs, the calls it makes, the size of what it builds, the memory it
takes) or to compare the same work on a small and a large input, never an
absolute limit in milliseconds, since wall-clock time changes with the
machine and makes a flaky regression test. The ask shows one: count how many
times a scan's loop runs on 1,000 and on 2,000 copies of the input, and
assert the second is at most about twice the first. When only time can show it, the
exploit proves by `timing`: its attacker says so, or its code reads the
clock (`Date.now()`, `performance.now()`, `time.perf_counter()`,
`Instant::now()` and the like), whatever its attacker said. The sandbox then
runs it three times, at HEAD and on each side of its proof, and it stands
only when every run agrees; one whose runs disagree is not run, saying so.
Its `verified` keeps how many ran and were red, and the report and its
draft mark the proof `timing`, which is less sure than an assertion. One an
earlier run proved by timing is listed apart for the next attacker, which
is asked to write it again by count; its count proof runs as its own, and
once it confirms the hole, under its title and file, it takes the timing
proof in.

A hypothesis's `severity` is how bad the hole would be were it there. A
refuted one ends at `info`, and the attacker's severity is kept apart as
`estimated_severity`; one confirmed later takes it back.

A review's finding takes a recorded PoC run the same way: the review tool's
`verified`, on any finding, `confirmed`, `refuted` or `not_run`. An attack
finding in a review (the review tool's `attack: true`) with no recorded run,
its description starting `unconfirmed:`, is followed up as well.

## Time, tokens and metrics

The attack runs on a large model and reads more than a reviewer. On one
measured change of about 700 lines, one attack took 6 to 8 minutes and read
0.7 to 0.9 million tokens ([measurements](measurements/2026-11-presets.md)).
`per-item` spends part of that on every change after the first attack, so
`sensitive` or `release` is the usual choice.

devflow measures an attack by its time, its tokens and what it found, never
by dollars: what a CLI prints of a turn's cost is never read, and no agent
CLI is given a cap in dollars. Each attacker's turn is held by its timeout
alone (40 minutes); the report says whether one reached it (each
attacker's `cap_hit` in attack.json; attack-report.json's `run_cap_hit`,
and the markdown's header).

A devflow.yaml an older devflow wrote may still hold `stages.attack.budget`
(`run_usd`, `month_usd`). It loads and runs as before, its budget read by
nothing: no amount stops a run, and `devflow status` and `devflow doctor`
each say once that it is no longer read. Take the line out of the file. A
ledger line or an `attack.json` an older devflow wrote with a cost still
reads; its dollar figure is never summed or said.

Each run's numbers are kept on its report and in the project's ledger,
beside its runs and never in the repository. `metrics.duration_ms` is the
attackers' turns; `profile` says where the whole run's time went:
`prepare_ms` before the attackers, `attackers_ms` their turns,
`run_again_ms` the runs again (beside those turns), `proof_ms` the proofs
of what they wrote, `feedback_ms` their second turns and the runs of what
those rewrote, `timing_ms` the runs past the first of a proof by time,
`bypass_ms` the turns that tried to get past a fix (only once one was
asked), and `total_ms` (the
ledger's `wall_ms`); the markdown says it in one line. `devflow status --attack` adds
them up: runs, time and tokens, what was confirmed, what the review's security reader
missed (a variant outside the diff is not counted as missed), and the run
mode those numbers suggest. `metrics.by_attacker` names each attacker's
lens.

Each ledger line also names its holes (`holes`, at most 50: a key, the
class, the cause, the severity, when it was confirmed and, once its proof
holds, when it was proven) and the places a control refuted (`refuted_keys`,
at most 50). A key is a hash of the file and the class family devflow
derives, a chain being its own hole, so the attacker's words never make two
holes of one or one of two; a variant or a bypass is its own hole and keeps
its hole's cause. From those, `devflow status --attack` says how long a hole
stays open (`time_to_proof_ms`: the median and the worst, from its first
confirmation to the first proof that shut it, within its work, and how many
holes were shut; a variant outside the diff, which its item never proves,
starts no time), which causes come back (`causes_again`: each cause
confirmed in two runs or more, with in how many, a variant outside the diff
counting as its run's, and a hole its work already had, run again while it
stays open, not counting again), how many places a control was said to stop
were confirmed by a later run of the same work (`refuted_wrongly`; one a
green run alone refuted is not counted), and `advice` to write a cause that
comes back into the security reader's overlay. A work is an item, a
surface whatever its head, or the ranges, all of them one work (the
attack runs a range's holes again in a later range of its line, and the
ledger keeps no head to tell two lines apart); a hole a proof shut and a
later run confirmed again counts as its cause coming back. A session's or a sandbox's run of an exploit
says when it was recorded (`verified.when`, `ran.when`; the first, while
its result stands), and a proof made again keeps when its hole was first
shown shut (`proof.shut_at`).

## Reports and issue drafts

Each attack run writes its report beside `attack.json`: markdown
(`attack-report.md`), JSON (`attack-report.json`) and SARIF 2.1.0
(`attack-report.sarif`), and issue drafts under `drafts/`: one per family,
then one per confirmed hypothesis no family holds, then one per confirmed
hole carried that no family holds (`carried-<n>`). No exploit's code is in any of them. `devflow attack <item>
--report <run> --format md|json|sarif` prints one. devflow publishes none of
them: they are the host's to show and to send where the person says.

They are what a person shares, so they carry none of the attack's own
words. Each holds only what devflow sets, each field in its own shape: the
status, severity and class from their own words (`stored-xss` is `xss`,
`denial-of-service` is `dos`, `tls` is `transport`, `provenance`,
`content-spoofing` and `origin-confusion` are `integrity`; a class devflow
does not name keeps its own name when it is lowercase words joined by
hyphens, `attack/<class>` in the SARIF, and any other is `other`), the id, the file when the commit attacked has it (any
other the attack names, an exploit's own path included, shows as `<…>`),
the line, the run,
who ran its exploit and how it ended (confirmed or refuted by devflow's
sandbox or by the session), whether its proof is an assertion or `timing`,
a refuted one's `estimated_severity`, and apart from it the proof's commits
and results: confirmed is not proven, and a confirmed hypothesis with no
proof yet says so. What it took in (`merged`) is listed by each one's id and
run, or the number an attacker gave it (`said_as`) and its agent, and the
markdown gives each hypothesis that took others in one line, under "From
earlier runs" or "Merged in this run". attack.json and attack-report.json
keep the class by the same name (`class`), the attacker's own word beside it
(`class_said`) when it differs, in the report only as lowercase words joined
by hyphens. A
field the attack wrote in any other shape shows as `<…>`.
Its `mode` is `item`, `range`, `retro` or `surface`, the markdown's first
line says it, and a range's or a surface's attack runs on `asked`, not an
item's `stages.attack.run`.
What a class of hole lets an attacker do, and what shuts it, is said in
devflow's words for that class (`info-disclosure` is one, said
`information-disclosure`, `info-leak` or `user-enumeration` too), and only a
confirmed hypothesis is said to be there: a refuted one says it was refuted,
with nothing to fix, and one not confirmed says so. The fix of one whose
attacker named a cause devflow knows is that cause's, alone as in a family,
as the class says it: a list kept by hand (`hand-kept-blocklist`) is built
from the IANA registries in an `ssrf` guard, taken from the list the parser
or the spec keeps (the WHATWG rendering rules) in an `xss`,
`prompt-injection` or `markup` hole, and fixed as its class says in any
other. Template injection (`ssti`, said `template-injection` too),
`mass-assignment` (`over-posting`, `autobinding`), `race` (`toctou`,
`race-condition`), `upload` (`file-upload`, `unrestricted-upload`) and
`logging` (`missing-logging`, `insufficient-logging`, `repudiation`) are
devflow's classes too; `ssti` and `injection` name one hole only on the very
same line. Their causes have their fixes: a request bound onto a record
field by field (`unchecked-binding`) binds an explicit list of fields, a
check and a later use (`check-then-use`) become one step, a file taken by
its name or declared type (`unchecked-upload`) is checked by its content
and size and stored under a name of the project's own, outside what is
served or run, and a refusal or a privileged action that leaves no record
(`no-security-record`) writes who, what and when where the actor cannot
change it. A `logging` hypothesis is held at `medium` at most, whatever its
attacker said, unless it is itself a chain: a step of one stays at `medium`
at most, and the chain holds at what it reaches. A class devflow does not
name is said in the words of the class its attacker said it is nearest
(`near`), else the report sends the reader to attack.json.

Variants of one root are one family. Two or more **confirmed** hypotheses
of one file and one family of class whose attacker named one cause for them
are the same hole reached by other inputs: gaps in one blocklist, hidden
text one extractor lets through. The attacker names, for each hypothesis,
its `cause` from devflow's list (`hand-kept-blocklist`,
`pattern-parsed-markup`, `super-linear-work`, `unverified-peer` and the
like) and its `root`, the function, rule or list at fault by its name in
the code; variants share both. One that names neither joins the only root
of its file and class. A refuted, tried or not_run hypothesis is never a
variant. A confirmed hole carried to the next run is one, still open: its
family counts it (`carried`, apart from those `confirmed` in this run), and
lists it by the run that showed it, said carried. attack.json and attack-report.json list each family once
(`families`: its id, class, file, cause and confirmed variants) with its
cause's fix in devflow's words ("build the blocked ranges from the IANA
special-purpose address registries", "parse the markup with a real HTML
parser"), else its class's, each hypothesis names its `family`, the
markdown gives each one line under "Holes by root", and each family is one
draft listing its variants in the order of their lines, who confirmed each
and its proof. The root's
name is the attack's own word, so it groups variants and is shown nowhere.
A scanner finding keeps its tool's names
and the tool's own fix in plain words; a flow's fixes name only the
repositories they touch.

Each hypothesis says whether the attempt leaves a record the project could
see: its attacker answers `record`, `kept` with where it is written
(`record_at`, the file and line of the log or audit call), `none` or
`unknown`. Any other word, or none, is `unknown`, and a place is kept only
for a kept one, as a relative file at HEAD and a line; a record said kept
with its place missing, in another shape or not at HEAD is `unknown`, so an
attacker's word alone keeps no hole off the list. attack-report.json
gives each hypothesis its `record` and `record_at` and lists under
`no_record` the confirmed hypotheses and those a control refused that leave
none, or none devflow could place (each one's id, status, class, file,
line and record); the markdown gives each one line under "Leaves no
record", and the SARIF carries `record` and `recordAt`. A team sees what it could not have detected beside what it must
fix.

So no payload, secret, address or exploit code reaches a report or a
draft, whatever shape the attack gave it. The attack's own account (its
title, reasons, impact, fix and call paths) stays in the run's
`attack.json`, for the person to read and to put into the issue in their
own words.

## In CI

`devflow attack --range A..B` attacks a release range headless, as a
pipeline runs it, with the stage's settings:

- It writes `devflow-attack.sarif` and `devflow-attack.junit.xml` in the
  current folder (`--sarif FILE`, `--junit FILE` to name them), each held
  to what devflow sets, as the report is. Its run, and each exploit, stay in
  the project's vault, outside the checkout.
- It exits 0 when nothing confirmed is in `review.block_on`, 1 when a
  confirmed exploit is, or one that severe could not run for its environment
  or build, and 2 when it left a hypothesis there not run, or when the attack could not run: a devflow.yaml that does
  not read, devflow on with its attack stage off (as in a devflow.yaml that
  names none), or no attacker answering or trying a hypothesis.
- A hypothesis no sandbox ran proves nothing either way. Each is warned of
  on stderr (and as a `::warning` on GitHub Actions), with why and the step
  that fits it, and is a skipped case
  in the JUnit, never a quiet pass. Set `stages.attack.test` and a sandbox
  the runner has: GitHub's hosted runners have docker, so `sandbox: docker`
  with an `image`.
- No security target or stack is in force there: both are confirmed on the
  person's terminal, so exploits run with no network at all.
- The project's ledger, `.devflow/runs/attack-ledger.jsonl`, keeps each
  run's numbers and the holes it left open, which the next attack runs
  again: a runner that starts from a fresh checkout each time keeps it only
  when the pipeline caches that folder. GitHub scopes a cache to the ref that saved it, and a tag's
  run reads only its own and the default branch's, so the example runs from
  the default branch, by hand, with the range as its input.
- devflow runs only where the person switched it on. A pipeline has no
  terminal for `devflow setup`, so the job writes that
  decision for its own checkout, as it is given its secrets.

GitHub Actions, run from the default branch before a release:

```yaml
name: attack
on:
  workflow_dispatch:
    inputs:
      range: { description: "the release range, A..B", required: true }
jobs:
  attack:
    runs-on: ubuntu-latest
    # The SARIF upload writes code scanning alerts.
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: actions/cache/restore@v4
        with:
          path: .devflow/runs
          key: devflow-runs-${{ github.run_id }}
          restore-keys: devflow-runs-
      - name: devflow and the attacker's CLI
        run: |
          curl -fsSL https://raw.githubusercontent.com/jholhewres/devflow/main/install.sh | sh
          npm install -g @anthropic-ai/claude-code
          mkdir -p ~/.config/devflow
          printf '{"enabled":["%s"]}' "$PWD" > ~/.config/devflow/consent.json
      - name: attack the release
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          RANGE: ${{ inputs.range }}
        run: ~/.local/bin/devflow attack --range "$RANGE"
      # Saved whatever the attack's exit code, so a failing run's numbers count.
      - uses: actions/cache/save@v4
        if: always()
        with:
          path: .devflow/runs
          key: devflow-runs-${{ github.run_id }}
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: devflow-attack.sarif }
```

Jenkins:

```groovy
pipeline {
  agent { label 'docker' }
  environment { ANTHROPIC_API_KEY = credentials('anthropic-api-key') }
  stages {
    stage('Attack the release') {
      steps {
        sh '''
          curl -fsSL https://raw.githubusercontent.com/jholhewres/devflow/main/install.sh | sh
          npm install -g @anthropic-ai/claude-code
          mkdir -p ~/.config/devflow
          printf '{"enabled":["%s"]}' "$PWD" > ~/.config/devflow/consent.json
          previous=$(git describe --tags --abbrev=0 HEAD^)
          ~/.local/bin/devflow attack --range "$previous..HEAD"
        '''
      }
    }
  }
  post {
    always {
      junit allowEmptyResults: true, testResults: 'devflow-attack.junit.xml'
      archiveArtifacts artifacts: 'devflow-attack.*', allowEmptyArchive: true
    }
  }
}
```

## A flow across repositories

A hole can start in one repository and land in another: an API writes a
job, a worker reads it. A workspace manifest, `workspace.json` in devflow's
folder, names the repositories beside the project and the flows between
them, each with a writer, a reader and the contract. `attack` with `flow`
(or `devflow attack <item> --flow <name>`) reads both sides and the contract
with the change, and a hole across them names the fix on each side. The root
is the project or the folder above it. Every repository is a git repository
under it, and every side is a file inside its repository that is never
hidden and never reached through a link. Any other path is refused. No host
is needed. Each side reaches the attacker as data, in a fence longer than
any run of backticks in its file, so a file cannot close its block early.
A control named in another repository of the flow, as
`<repository>/<path>`, counts when it is a file at that repository's own
HEAD; any other is no control named. attack.json keeps where it was read
(`control_at`: that repository and its commit, said by devflow alone: one
an answer carries is dropped), and the refutation is carried to the next
attack only while the flow is given again and no commit of that repository
changed or removed the file since; the checkout's own repository named is
read as the checkout's path, whose changes reach it as any control's do.

## Several attackers

`stages.attack.attackers` declares up to four attackers, each an `agent` and
a `model`, to cover each other's blind spots. They run one after another
unless `stages.attack.concurrency` says how many at once; each turn has its
own timeout, so one after another takes up to that many times as long. Their hypotheses
are consolidated: the same file and class within a few lines, found by two
attackers, are one, naming every attacker that found it; one attacker's own
hypotheses stay apart. An attacker that refuses or fails leaves its part not
run, and devflow switches no other agent or model in its place. Each
attacker's time and tokens are kept on the report, its second turn's among
them. The second turns run as the
first did, one after another unless `concurrency` says otherwise.

Each attacker may name a `lens`, where its turn starts reading; it still
reports any hole it finds:

| Lens | Where it starts |
|---|---|
| `access` | who may do what: the owner of every id read from outside, each route's role check, tenants kept apart (IDOR, `mass-assignment`), whether refusals and privileged actions leave a record (`logging`), and the lines devflow reads as auth or crypto |
| `injection` | every sink untrusted text reaches (a query, a command, a path, a template (`ssti`), HTML, a header, a log) and where a file taken in is stored and served (`upload`), devflow's kinds of sink among them |
| `model` | what a model reads and what its output reaches (OWASP Top 10 for LLM applications) |
| `supply` | dependencies new or changed, the lockfile, build and CI configuration, update and integrity checks, secrets in configuration |
| `logic` | steps skipped or repeated, races between a check and its use (`race`), limits and quotas, replay, state machines |

Its words come right before what it is asked, in its first turn, its
second and its turn on a proven fix, each a process of its own. The same
agent and model through two lenses are two attackers, each shown only its
own hypotheses. Any other word is refused, naming those devflow knows.
`attack.json` keeps each attacker's `lens`, and the reports name it beside
what that attacker found.

```yaml
    attackers:
      - { agent: claude, model: large, lens: access }
      - { agent: claude, model: large, lens: injection }
      - { agent: codex }                 # no lens: the whole change, as before
```

## What the attack knows of your project

With the attack stage, a project gives the attack its own context in two
files of devflow's folder. `threat-model.md` lists the assets, the untrusted
inputs, the trust boundaries and their controls; each attack reads it and
proposes its update as a diff, which you take or leave.
`reviewers/devflow-security.overlay.md` adds the project's context to the
security persona: it comes after the persona's rules and cannot remove one.
`devflow persona show devflow-security` prints what a reader reads, and each
run's context names the persona and the overlay by their digests.

## Scanner findings, reachable or not

A check whose `report` is `sarif`, `npm-audit` or `govulncheck` is read as
findings at their package and place, from the report the check writes into
`$DEVFLOW_REPORT_DIR` (for example `npm audit --json >
"$DEVFLOW_REPORT_DIR/audit.json"`, or `govulncheck -json ./... >
"$DEVFLOW_REPORT_DIR/vuln.json"`). Such a check passes or fails by its
report, not its exit code. The attack is given each one and says whether untrusted input reaches
it, with the call path. Its report lists the reachable ones with their fix
apart from the rest, the noise a scanner alone leaves you with. One the
attacker said nothing of is `assessed: false` and counted as not assessed,
never as not reachable. Past 30 findings the least severe are left out;
attack-report.json's `scanner` and the tool's summary say how many
(`left_out`, beside `not_assessed`).

`devflow setup` and the `setup` tool's preview offer each scanner found on
the PATH as an open decision, with the check it would add: gitleaks for
secrets, with `--redact` so its report holds none of them, osv-scanner for
dependencies, govulncheck for a project with a `go.mod` at its root (never
one nested under it) and `go` on the PATH, `npm audit` for a project with a
`package-lock.json` of any size, and semgrep for code. None is added
without your yes (on the terminal, its own question; through the tool, a
`set` entry naming its check, `stages.execution.checks.<name>`), and one
not installed is not offered. Once devflow.yaml holds a scanner's check,
neither the preview nor `status` lists it as open. Each writes its report
into the report folder through a script, as any check does. All but
gitleaks reach the network as they run: semgrep to fetch its rules, the
others to ask a vulnerability database (npm audit sends the dependency tree
to the npm registry).

## Payload repertoire

devflow ships generic cases by attack class: SSRF, ReDoS, path traversal, SQL
and NoSQL injection, XXE, deserialization, prompt injection, XSS, command
injection, template injection (`ssti`) and open redirect. Each case is a neutral input
and what safe code does with it. A URL's host is loopback or private on port
1, a name that resolves nowhere (`.test`, `.example`, `.invalid`) or an
address IANA keeps for documentation (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`); a bare address leads
inside or is kept for documentation; no name or e-mail address ends in a
real place, and no case names a real project or person. A real place is any two-letter country's, any top-level name IANA
delegates (in Unicode too), or a name networks use inside (`internal`,
`local`, `corp`…). A dotted word that ends in one is refused wherever it
stands, a file's or a call's name included (`main.rs`, `App.java`,
`subprocess.call`), unless a code span says it is code: in backticks, a
relative path whose first part is not a host (`./main.rs`, `src/App.java`)
or a call (`subprocess.call()`). A span that holds a scheme, a userinfo, a
backslash or `//` is judged as any text. The
IANA names are a dated snapshot, `flow/payloads/tlds-alpha-by-domain.txt`;
to refresh it, download <https://data.iana.org/TLD/tlds-alpha-by-domain.txt>
over it and update the version and size the payloads test pins.

This check is best effort. The readings it covers are listed, each with a
case it refuses (`payloads::READINGS`): IPv4 as `inet_aton` reads it (four
dotted parts anywhere; one decimal, hex or a short form in a URL, since in
prose a number is a number), IPv6 and IPv4 mapped in it, a cloud's metadata
addresses, UTS 46 (fullwidth digits and full stops, ignored code points),
IDNA2003's own readings (zero-width joiners dropped, `ß` as `ss`), IDNA's
other full stops, a top-level name in Unicode, punycode or any case, a
URL's slashes as WHATWG reads them (backslashes, or none after `http:` and
the other special schemes), a real host as a URL's userinfo, a URL's host
in any spelling (percent-encoded too) and a trailing dot. Each case is one
only its reading refuses. A resolver that reads text some other way
may still find a host in it. What keeps a case from reaching
one is the sandbox it runs in, which has no network. `devflow payloads table <class> --runner
jest|vitest|go|pytest` prints a test table with a `check` function you fill
in for the code under test. `stages.attack.regression: [ssrf, redos]` gives
those classes' cases to every attack. A case an attack proposes stays in its
report until you keep it with `devflow payloads add <item> <case>` on a
terminal, in `payloads/<class>.json` of devflow's folder. A case an attack
proposes holds no host syntax at all (no URL, no port, no `@`), so a
parser cannot read a host from it in a spelling no check foresees; an
address kept for documentation, written plainly (`192.0.2.1`,
`2001:db8::1`), is the one exception.

The prompt-injection table tests the code that builds a model's messages,
with no model called. Each case is text a user, a tool or a document wrote.
You fill in `build`, which gives the text to your message builder and returns
the messages it built. A case is followed by its markers, runs of two or more
words it holds; a marker your builder says on its own is not counted. The table fails when the text became a system,
developer or assistant message, or when a tool's output reached the model
outside its tool role or tool_result block. Whether a tool that writes asks
the person first, and how a delimiter is escaped, is left to the security
review.

## A local stack to attack

`security.stack` names a compose file of the project. You confirm it in a
terminal with `devflow config set security.stack compose.yaml`. The terminal
lists its services and the SHA-256 of the stack as compose resolves it, so a
change to anything it pulls in (an `.env`, an include) is not in force until
you confirm it again. MCP `set` and `setup` refuse the field.

Before an attack, devflow starts the stack on a network of its own that
docker makes internal, so nothing on it reaches beyond it. The exploits run
in the docker sandbox (chosen whenever the sandbox is `auto`), attached only
to that network, with the services' exposed ports as targets. Only an exploit
that says which target it reaches joins the network; every other exploit has
no network at all. Each service runs on the image it was confirmed with,
pinned by its id, and an image that is not on this machine is refused. The
stack is taken down when the attack is done, even when it failed. An exploit
confirmed against the stack is proven at HEAD only, since the stack runs the
checkout as it is.

A stack may say only what keeps it on its network. Each service has an
image and nothing beyond these keys: command, entrypoint, environment,
expose, healthcheck, depends_on, working_dir, user, labels, restart, tmpfs,
read_only, stop_signal, stop_grace_period, networks (only devflow's), plain
volumes, binds from inside the project, init and hostname.
Anything else is refused before anything starts: a build, a published port,
the host's network, pid or ipc, privileges, devices, secrets and configs.

## Where exploits run

Set `stages.attack.test` to the command that runs one exploit test (it gets
the test's path as `$DEVFLOW_EXPLOIT`), and devflow runs each exploit itself
in a throwaway worktree of HEAD, as your own user: in docker with no network
and the image `stages.attack.image` names, or in bwrap with a network
namespace of its own. With a stack, an exploit that names one of its
targets joins only the stack's internal network. A target is matched by its
origin: `http://web:80/api` names the stack's `http://web`, never
`http://web:8080`. Each exploit gets a
worktree of its own, dropped whole after it ran. The checkout is out of
reach there, only the throwaway copy is written, and time, CPU and memory
are capped: docker caps the container's memory, CPUs and process count;
bwrap hides `/run` and your home folder (showing back only the project's
dependency folders and the toolchains on your `PATH`, read-only), and its
CPU and memory caps hold per process, with no cap on how many it starts.
The project's dependency folders (`node_modules`, `vendor`, `.venv` and the
like) are mounted read-only into each worktree where the project keeps
them, from the checkout, else from the repository's main worktree, so an
exploit test never fetches them offline, even when the attack reads a
detached tree of a range. They are mounted, not linked: a runner that
resolves a link would reach the checkout, which the run never sees (PHP's
autoloader finds the project's classes beside `vendor`).
While the attacker works, each exploit an earlier attack left open
(confirmed, or tried: a red run that did not name its test among them), of
the same work or of a range whose head this one's history holds, in their
eight newest runs (one whose attacker wrote nothing hides none before it),
or carried by them, is run again at HEAD from the run that kept it: red is
confirmed again, green is refuted (the hole is shut), and one that cannot
run stays tried with why. The runs go beside the attacker's turn, not before
it, at most three at once (fewer on a machine with under six processors); an
exploit that proves by time, or reaches the stack, runs alone. The attacker is told each, with how it
ended in the run that kept it, and covers the rest; the report counts them
as `run_again`, each with where it came from under `again`, with what it
had taken in by then (`merged`), and keeps its exploit so the next attack
runs it again too. The attacker names, by each one's id, the cause of those
that have none (`causes`).
At most twelve run again (`run_again_cap`): the most severe first,
confirmed before tried, then the one longest not run. None past the cap is
dropped: each is `carried` to the next run (`carried: cap`, counted in
`run_again_capped`), its exploit kept in this run under
`exploits/carried-<n>/`, and runs first among its severity there. A
confirmed hole whose exploit is not in its run is carried too
(`no_exploit`), as is one an earlier attack did not run that the attacker
does not name again (`not_named`, listed to the next attacker); the third
attack in a row that leaves it unnamed drops it, and says so (`dropped` in
both reports, "Dropped" in the markdown). Each carried keeps
the run and the id that showed it under `again`, the attacker is told those
carried so it does not look for them again, the reports list them ("Carried
to the next run" in the markdown, `carried` in attack-report.json, each at
its file and line, and a confirmed one in the SARIF, `carried: true` at the
level of its severity, with its family's draft or one of its own), and a
confirmed one carried past the cap holds at `block_on` as a run would. Only
an attacker's exploit confirmed at its place takes a carried hole in, and
only as the same hole (below); anything else said there leaves it carried. A hole a newer run showed shut (its exploit green) is not
brought back by an older run that confirmed it, unless a run newer still
showed it again. A hole once confirmed is run again, carried with why, or
shown shut by a green run: it never leaves the lineage.
Earlier attacks are read only from outside the checkout: a report the
repository carries never decides what is refuted. With devflow as its own
host an item's runs are in the checkout (`.devflow/runs/`), so each
attack's report and exploits are also kept in devflow's cache for the
project, under `attacks/<item>/<run>/`, and the item's next attack reads
only that copy; the gate reads it with the run beside the item, and a hole open in either
holds. The session's
runs (`verified`) and each proof keep the run again, its report and the
exploits of the hypotheses the call added (a bypass's), only when the copy
holds that run as it stood before the call: a run found only in the
checkout, or changed there since, never enters it, and no other file of
the run's is copied then. An item keeps its
sixteen newest runs there, and a link or a file past an exploit's size is
not copied. A cache that would resolve inside the checkout is refused
before anything is made there: the attack runs, and its answer says
(`lineage`) that its run is not kept for the next one.
What the newest earlier attack refuted with a control named (or read in
the code), and what it carried as refuted, is
read against the files whose code changed since its head, work not
committed yet included: one stands while
neither its file nor its control changed (one with no control named, only
while nothing did), so an attack run again on the same range refutes
nothing again. When that head cannot be read, the change's own files
decide, by the control alone. Each is listed to the attacker, and in
`refuted_before`, with the run and the id that refuted it; one the attacker
names again (by `same_as`, by its title in that file, or refuted again at
its place or behind its control) stays there marked `named_again` instead of
being counted anew, and the report counts them as `named_again`. What that
attack did not run, and what it carried not run, is listed too, by the run
and the id that did not run it, with its cause and root, and one named
again carries `again`, its `was` `not_run`: by `same_as`, by its title in
that file or its place, by its title in any file of one family of class, or
by its fault in any file (one family of class and one cause, at one `root`
or exploit target both name). An attacker proposing it again elsewhere
names it by what is at fault, not by where it looked; one that names no
root is never matched by its cause alone, so a distinct hole stays carried.
When no code changed since the newest earlier attack's head, work not
committed yet included, the attacker is told so: what that attack showed is
settled, and it looks only for what the threat model does not hold yet. It
writes the threat model again only when it should change: an empty one
keeps the project's, with nothing proposed.
One hole several runs kept, each attacker naming it its own way (the same
title of the same file, one class within five lines of one place, or one
exploit), runs again once: from the run that confirmed it, else the newest.
Two that runs confirmed, each with an exploit of its own, are taken for one
by their place only when they are on the very same line with one cause (or
none named): two patterns of one function a few lines apart are two
variants, each run again with its own exploit and held together by their
family, and a run that showed one shut does not shut the other.
Classes that name one kind of hole are one there, as they are when two
attackers of one run are merged: `tls`, `ssl`, `certificate` and
`transport`; `authn`, `session` and `jwt`; a class and its other names
(`idor` for `authz`). `crypto` joins `tls` only on the very same line: a
few lines on, it may be a weak hash. Any other two classes stay apart, even
on one line: `authn` and `authz` in one handler are two holes.
The attacker's own account of a hole the run again confirmed is not counted
twice; another variant beside it, with an exploit of its own, is run. The hypothesis kept says what it took in, under `merged`, each once:
one an earlier run kept by the run and its id there (`id`, read from its
`again` when an older report gave it none), one an attacker of this run
wrote by the number its attacker gave it (`said_as`, never one of the
report's ids, with who found it), and each one's class, place and title,
never its exploit. One named neither way is left out. A count proof that
takes in a hole proven only by time is that hole run again: it carries its
`again` as well.
A red run confirms only when what it printed names the exploit's test, its
parts joined as the runner joins them (jest's `describe › test`, vitest's
and Pest's `describe > test`, pytest's, cargo's and PHPUnit's `::`, Go's
subtest with `_` for a space), and no harness error says the test never ran
(a file that does not load, a compile or build failure, a missing module,
package, test target, fixture or class): all of it is read, not only the
end the report keeps. A name made from a template (`it.each` with `%s` or
`$field`) is read with each placeholder standing for one case's words on
one line. An exploit says the words its failing assertion prints
(`fails_with`: a marker of its attacker's own in the assertion's message,
one line of eight to 120 characters), and a red run that names its test
confirms only when what it printed holds them. One that does not failed
another way, an exception before its assertion: it stays tried, `not_run`,
"red, but not as its exploit said". A line of the output that holds a line
of the exploit's own code with the words in it is the runner showing the
code around a failure (jest's and vitest's frame, pytest's source), and
counts for nothing. A proof's side is held to the same words, and red
another way there is an error. So is the session's `verified`: a
`confirmed` run of an exploit that says its words is refused unless its
`evidence` quotes them as the run printed them. A proof by time is held to them in each of
its runs. The words are the attack's own: attack.json keeps them, and no
report or draft does. An exploit that says none, as one an earlier run kept
without them, is judged by its test's name alone; so is one whose words say
nothing of the hole, fewer than eight characters or held by its own test's
name, which any red run of it prints. A green run whose runner says no test ran (`no tests to run`,
`running 0 tests`, `No tests executed`) refutes nothing: its name or place
matched no test, and it stays tried with why. A run whose environment or
build failed shows nothing of the hole, red or green, even when its runner
names the test (Go's `no such module: fts5` when the build tag that builds
it in is missing): a build, compile or collection failure, a package or
command missing, a setup that broke, a module, extension or library missing
as it runs, a panic before the test was named, or a time out while it still
fetched or built. A green run counts only what kept its test from running,
or a missing module in a test that skipped: a fix that logs the error it
now catches still passes. Such a run stays tried, `not_run` with
`env_error` and the line that said so (redacted, kept in attack.json only),
and a proof's side that ends so is an error. When one same error, its
`file:line:` set aside, stops two or more exploits of a run, the reports
say it once with what to change (`env_warning`; `counts.env_error` and the
ledger count them), and `devflow doctor` points at the newest attack with
the command detected from the project's Makefile or CI when it differs from
the one set; an attacker's typo stops only its own exploit and warns of
nothing. The session's `verified` settles such a hypothesis once it ran with
the command fixed: the sandbox showed nothing. An attack that could not
run is no evidence that the hole is not there: one stopped so at
`block_on`, or a hole an earlier run confirmed whose run again was stopped
so, holds the item at the gate, asks for changes in the verdict and fails a
release range's CI run, as a confirmed one would; the reports and `doctor`
say how many hold it, until a run settles it (a session's `not_run`
settles nothing). Below `block_on`, a new one is a warning to follow up.
A Go project's exploit test
runs from the folder of the `go.mod` nearest the exploit, so an exploit in
a nested module (its own `go.mod`, a `go.work` above it found by Go) runs
in that module, and runs `go test -v`, naming its test as it starts, with
the build tags its
own tests use: the `-tags` of a `go test` line of its Makefile, task runner
or `.github/workflows`, a make variable read where the file sets it, a
commented line not read; only when no line runs `go test` are a `go build`,
`go vet` or `go run` line's tags taken. The attack's question proposes it
so. Cargo and Go run the test
the exploit names; jest, vitest, bun, pytest, PHPUnit and Pest run the
exploit's whole file, so green there is every test of that file passing.
`auto` takes docker on this machine, with the image set or, when docker has
it already, the one found for the project's runner; else bwrap, and `devflow
doctor` says why it is not docker and how to have it. A docker client that
leads to another machine (`DOCKER_HOST`, a context) is refused: that machine is
[a choice of its own](#another-machine). bwrap needs
unprivileged user namespaces, which Ubuntu restricts from 23.10
(`kernel.apparmor_restrict_unprivileged_userns=1`); `devflow doctor` says
which one runs here.
Where neither sandbox works (docker needs the image), or the command is not
set, the exploit stays `tried` with the reason, and the session runs it.

`devflow doctor --attack` proves the sandbox and the command before an
attack is paid for, with no model called, and only in a project the person
switched on, as an attack runs: the command and the image are the file's.
It runs a canary of two tests devflow writes itself, one that fails on its
assertion and one that passes, through `stages.attack.test` in the attack's
sandbox at HEAD, and reads each run as an exploit's is read: the attack is
ready when the red one came back red naming its test and printing its
assertion's words, as an exploit's `fails_with` (a command whose reporter
hides the message would leave every exploit "not as said"), and the green
one green with a test run. Otherwise it ends non-zero and says, for each, why,
the line that stopped it and the field to change: `stages.attack.image`
when docker could not run the image or the image holds no such program,
`stages.attack.sandbox` when the sandbox could not start,
`stages.attack.test` for anything else (a build that fails, no test run, a
command that passes when its test fails, a red one without its words). The canary lives only in a
throwaway worktree, placed as an exploit is: the checkout is never written,
and a place a link takes out of the worktree is refused. It goes where the
runner finds a test of the project: a folder of its own in the Go module,
the `tests` of the first Rust package (a workspace's root holds none),
beside a JavaScript project's own tests and named as they are, `tests`
for Python and PHP. A JavaScript runner may leave some of those folders out
(an `e2e` of browser tests): where it says it ran no test, the canary goes to
the next, one place of each kind first, five at most and then the root, and a
test that names Playwright or Cypress gives no place. When none is taken the
doctor says it found no place and ends non-zero, with no command to change:
nothing was proven, and a command that runs no test at all ends the same way. With no sandbox here, or no command set, it says the
session would run the exploits and fails nothing. It has a canary for jest,
vitest, bun, cargo, go, pytest, PHPUnit and Pest; of a command of any other
runner it says so, and fails nothing. The plain `devflow doctor` names it
beside the sandbox it found, and says when `stages.attack.test` is not set.

### Another machine

`devflow setup --attack --server <name>` has a project's exploits run on the
docker of another machine: `ssh://<alias>`, as your ssh config names it, or a
docker context whose endpoint is ssh or TLS. Only you choose it, on a terminal
or through an agent you asked (`--yes`), which is kept as such. The choice
stays in devflow's own folder on this machine (`consent.json`), for this
project, over whatever its devflow.yaml says of `sandbox`; a server a
devflow.yaml names is not read. A context that leads to another endpoint than
when you chose it is refused until you choose it again. `--server local` comes
back.

Before your yes it shows that docker's version, whether it is rootless, the
image, what goes there and what stays. The image is pulled only on a yes of its
own, and stays there. Nothing else does:

- The commit, the exploit and the installed dependencies go as compressed
  archives through the container's input, into memory the container alone has.
  No folder and no docker socket is mounted, and no file is written there.
- `.git`, `.env` files, keys and tools' credentials stay here, told by their
  names, and a run lists what of the code and its dependencies stayed (`ran.left_out`). That is by
  name alone: **a secret written in the code goes with it**.
- A link that leads out of the project is left out. Of cargo's registry, its
  git dependencies and Go's module cache only what the project's lock names
  goes. At most 1536 MB,
  before compression.
- The container has the limits it has here: no network, no capability, a
  read-only disk, a cap on memory (the copy's size added, since it is held
  there), processors and processes. A docker that cannot hold one of them is
  refused. None of this machine's environment goes in.
- It ends when its time is up or this side goes away, watched over ssh from
  outside it, where no exploit reaches, and is removed by its name. devflow
  never prunes. Through a context there is no such watch: a hostile exploit
  whose connection drops for good may stay there until you remove it.
- ssh is run with no question asked, no agent and no port lent to it, and the
  host key held to what your ssh knows.

A server that does not answer, or dependencies built for another system,
processor or C library, leave the exploit not run, with why: never red, and
never run here instead. Reports say `external docker`, never its name. A
`security.stack` runs only on this machine.

### Languages

What each language devflow detects needs beyond its dependency folders is
given read-only, its toolchain held offline. Each row is proven by a
project of its own whose exploit runs in the docker sandbox: red comes back
confirmed by the sandbox, green refuted.

| Language | Exploit command | Image | What the run sees besides the worktree |
|---|---|---|---|
| Node | `npx jest "$DEVFLOW_EXPLOIT"`, `vitest run` (`pnpm exec`, `yarn`) | `node:22` | `node_modules`, each package's own too |
| Bun | `bun test ./<file>`, from the folder of the nearest `bunfig.toml` | `oven/bun:1`, or the version the project pins | `node_modules`, each package's own too |
| Rust | `cargo test --offline --test <file> -- <name>` | `rust:1`, or the version a `rust-toolchain` pins | `~/.cargo/registry` and `~/.cargo/git` as its `CARGO_HOME`, never its credentials or configuration; `CARGO_NET_OFFLINE`; a target of its own in the worktree, copied from the attack's one build of HEAD |
| Go | `go test -run <name> ./<folder>` | `golang:1` | the module cache (`go env GOMODCACHE`), `GOPROXY=off`, `GOTOOLCHAIN=local`, a build cache of its own; a committed `vendor/` is used as it is |
| Python | `python -m pytest "$DEVFLOW_EXPLOIT"` (`uv run`, `poetry run`, `pipenv run`) | `python:3.N`, the venv's | the project's venv (`.venv`, `venv`, or the one poetry or pipenv keeps elsewhere), made the one `python` runs, an editable install pointing at the worktree |
| PHP | `vendor/bin/phpunit` or `vendor/bin/pest`, also behind `composer test` (a project of each) | `composer:2` | `vendor` |

A project tests with Bun when a test script of its `package.json` runs `bun
test`, or, under a `bun.lock`, one of its workspaces' does and none installs
Vitest or Jest. Its `bunfig.toml` holds, what it loads first too, but for
`pathIgnorePatterns`, which would leave the exploit's file out. Bun shows the
code around an error that stopped a file from loading, its tests' names in it:
only its `(fail)` line says a test ran and failed.

In the sandbox, `uv run`, `poetry run` or `pipenv run` before the command
is dropped: the sandbox makes the project's venv the one `python` runs,
with the interpreter it was made from where the run can see it, else the
image's of the same version (a run with neither says so and stops). Its
packages are the venv's, and a path an editable install adds under the
project is said again under the worktree, so the run imports the code
attacked. So is a module an editable `.pth` imports that names the
checkout, setuptools' finder among them (the import hook it writes for a
layout a path cannot hold, its `MAPPING` leading each package to its
folder): a copy of it, the checkout's paths in it now the worktree's, is
found ahead of the venv's own.

A Rust project's exploits start from one build of HEAD per attack, once
two or more are to run: `cargo test --offline --no-run` in the sandbox,
offline, in a worktree with no exploit in it. Its `target` is mounted
read-only into each exploit's run and copied as that worktree's own, so
each compiles only its own code, and nothing one exploit leaves reaches
the next. A build that fails past its dependencies still gives them; an
exploit command with other flags (`--features`, `--release`) builds again
what they change.

Out for now: Ruby, Java and Kotlin, .NET and every other language. No
exploit command is detected for them; set `stages.attack.test` and
`stages.attack.image` yourself and the sandbox runs it, with the
dependency folders above but no cache of that language's own.
Known limits: a Rust project's one build of HEAD runs under the same five
minutes as an exploit; a pinned nightly
or an extra target is fetched, so it does not run offline; a project whose
tests need an extension or a library the image lacks (`pdo_mysql`, `intl`)
names an image that has it in `stages.attack.image`.

## What it finds, measured

`cargo xtask attack-bench` attacks small Go projects with a hole planted at a
known file and class, and twins with it shut, and counts per class what the
attack found, called refuted, could not reproduce and missed, and what it
confirmed in a twin. `--devflow PATH` measures another release, and
`--compare` sets two runs side by side. 0.7.6 and 0.8.0 both found all
eight holes planted: the benchmark is at its ceiling, and shows no
regression rather than a gain. The method and the numbers are in
[measurements](measurements/2026-12-attack-bench.md).

## Limits today

- **A headless reader cannot run its own PoCs.** Reviewers and attackers only
  read, so every exploit test is written by the attack and run in the sandbox
  or by the session, which then records it with `verified`.
- **Where no sandbox works, the session runs the exploits.** devflow does not
  sandbox the agent's own shell: it gives the targets in force and asks that
  nothing else be reached, but a command an agent runs runs with your
  permissions. See [SECURITY.md](../SECURITY.md) for what the sandbox
  enforces and what it does not.
- **A stack's exploits are proven at HEAD only,** since the stack runs the
  checkout as it is.
