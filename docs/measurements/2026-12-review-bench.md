# The review on a bench of known changes (December 2026)

> **Read with care.** The wrong blocks on this page were counted before anyone
> read them. Most blocks on these clean changes were later
> [shown to be on real flaws](2026-12-what-the-review-blocks.md).

What the review finds and what it wrongly blocks can only be counted where
the answer is known. [bench/review](../../bench/review/README.md) keeps
changes whose answer is known:

- 80 cases from cloudflare/security-audit-skill's bench, in the languages
  devflow runs;
- 4 of devflow's own: a broken acceptance criterion and a broken written
  rule, each with a clean twin.

Each case is reviewed as a range on its own, with no devflow.yaml, by one
reader (`claude`, `devflow-all`). The reviews on this page ran on the 44
`dev` cases only. `test` stays unread until a decision needs confirming.

Two arms, the same `devflow.yaml`:

- `baseline`: devflow 0.8.0.
- `p1`: devflow at 35e34a0, which has phase 0 and phase 1 (the code checks
  of every finding).

```sh
cargo xtask review-bench --arm baseline --split dev --jobs 4 --devflow ~/.local/bin/devflow
cargo xtask review-bench --arm p1 --split dev --jobs 4 --devflow target/debug/devflow
cargo xtask review-bench --compare target/review-bench/baseline.json target/review-bench/p1.json
```

| arm | cases | found | missed | clean | wrong blocks | not run | median tokens | median time | findings per review |
|---|---|---|---|---|---|---|---|---|---|
| baseline (0.8.0) | 44 | 15 of 20 | 5 | 20 of 24 | 4 | 0 | 190,831 | 85 s | 5.0 |
| p1 (35e34a0) | 44 | 14 of 20 | 6 | 22 of 24 | 2 | 0 | 172,096 | 87 s | 4.2 |

How to read the table:

- A vulnerable case is `found` when a finding devflow lets block sits at
  the truth's place: its file, within 10 lines of its lines, or naming its
  symbol.
- A clean case is a `wrong block` when any finding blocks.
- The judge is the place, not the mechanism.
- Each case ran once per arm, so a difference of one or two cases is within
  what one reader varies from run to run.

## What changed between the arms

Three cases graded differently:

| Case | baseline | p1 | Why |
|---|---|---|---|
| `ammonia-555x-fix` | wrong block | clean | no finding held back: the reader blocked less |
| `ha-frontend-gx3m-fix` | wrong block | clean | no finding held back: the reader blocked less |
| `ha-frontend-gx3m-regress` | found | missed | the finding at the truth was said `low` in confidence, so it held nothing |

One find was lost to the checks: a finding whose reader said it was not
sure of it. That is the rule as the proposal sets it, and it stays. Low
confidence is shown and never blocks.

## What the bench caught

The first version of the quote check was strict:

- every backticked span of the evidence had to be within two lines of the
  finding's `line`;
- a span quoting another file, such as a test, made the whole finding
  `not_found`.

On the same 44 cases that version found **4 of 20**, against 15 for 0.8.0:

- Readers quote context. In `sbmh.js:48 \`...\` · sbmh.js:55 \`...\``, the
  check took a finding at the right lines for invented code.
- The check now holds a finding back only when **nothing** it quotes can be
  found at HEAD.
- A quote is looked for in the file named by the place before it.
- One quote near the finding's line keeps the finding where it is.

With that rule, p1 finds about what 0.8.0 found, and blocks two clean
changes fewer.

This is why the proposal measures before a default changes. The phase 1
check as first written would have shipped a review that missed most of
what it used to find.

## What it does not say yet

- The judge checks where a finding is, not that it names the mechanism. A
  model judge reading the truth's `must_identify` is for a later phase.
- One run per arm and case: no spread is measured.
- The attack's control test is not measured here. The attack bench does
  not yet hold a hollow exploit.
