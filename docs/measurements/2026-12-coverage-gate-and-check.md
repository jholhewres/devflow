# Answers, the gate and the second check (December 2026)

> **Read with care.** The wrong blocks on this page were counted before anyone
> read them. Most blocks on these clean changes were later
> [shown to be on real flaws](2026-12-what-the-review-blocks.md).

What 0.10.0 costs as it ships, whether `coverage: enforce` can be offered, and
whether a second check takes wrong blocks away.

Every arm ran on the 44 `dev` cases of [bench/review](../../bench/review/README.md)
(20 with a hole, 24 without), each case once, one reader (`claude`,
`devflow-all`). The arms from `p1` on ran the code of 0.10.0 (phases 3 to 6);
`hints` ran phase 3's. One run per case moves an arm by a case or two on its
own, so a difference that small says nothing.

| arm | found | clean | wrong blocks | median tokens | median time |
|---|---|---|---|---|---|
| 0.9.0 | 19 of 20 | 14 of 24 | 10 | 113,782 | 62 s |
| `p1`, 0.10.0 as it ships | 18 of 20 | 16 of 24 | 8 | 111,192 | 64 s |
| `hints` | 18 of 20 | 16 of 24 | 8 | 111,274 | 66 s |
| `medium` | 20 of 20 | 6 of 24 | 18 | 104,367 | 63 s |
| `check-single` | 20 of 20 | 6 of 24 | 18 | 136,035 | 73 s |
| `check-council` | 20 of 20 | 4 of 24 | 20 | 130,472 | 72 s |

`medium` is `p1` that blocks on `medium` too; the two `check` arms are `medium`
with `review.check`.

## What 0.10.0 ships with

It finds one case fewer than 0.9.0 and blocks two fewer, which is within what
one reader varies, for 2% fewer tokens and 2% more time. Nothing it adds is on
by default but coverage in `shadow`.

## `coverage: enforce` stays opt-in

Held to `enforce`, 5 of the 24 clean changes would wait for a mandatory cell
nobody closed (`wrong_holds`). It was to be zero or near it. **Decision:** the
default stays `shadow`, and `enforce` is not recommended yet. A project that
switches it on has `devflow coverage waive`.

## The second check stays off

It refuted no finding in 88 reviews, for 25% to 30% more tokens than `medium`
and about 9 seconds more. A run read by hand says why. It works: it was asked of two
findings, and confirmed both. But a finding of `high` confidence skips it, and
in the runs whose readers' answers were kept (21 of the council's 44), about two
in three findings of `medium` or above were of `high` confidence.

**Decision:** `review.check` stays `off`, and nothing recommends it. Whether it
helps when it reads `high` confidence too is not measured.

## Blocking on `medium` stays the project's choice

It finds the two holes `p1` missed, and blocks 18 of 24 clean changes instead
of 8. `block_on` keeps its default.

## `hints` stays an arm

Naming the changed places that reach a sink found no more than phase 3's own
run (18 against 19), for 15% more tokens.
