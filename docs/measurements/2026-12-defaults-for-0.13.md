# What may become a default in 0.13 (December 2026)

A feature becomes a default when it costs at most 20% more tokens and time and
blocks no more clean changes wrongly. The cases are those of
[bench/review](../../bench/review/README.md), read by devflow 0.12.1 and one
reader (`claude`). A block on a clean change counts as real only when the flaw
was shown at that commit; the same flaws are known to every arm.

## Knowledge, on the `test` split

`dev` had [allowed it](2026-12-defaults-measured-again.md); `test` was read once,
to confirm.

| arm | reviews | found | clean | on a real flaw | wrong blocks | median tokens | median time |
|---|---|---|---|---|---|---|---|
| `p1` | 40 | 16 of 18 | 16 | 4 | 2 | 138,646 | 56 s |
| `knowledge` | 40 | 16 of 18 | 17 | 2 | 3 | 145,461 (+5%) | 57 s |

It found nothing more and blocked one more clean change wrongly, so
`review.knowledge` stays `off`. One block in 22 is within chance: this does not
show that it harms, only that nothing here pays for it.

## Lessons, on `dev`, now whole

| arm | reviews | found | clean | on a real flaw | wrong blocks | median tokens | median time |
|---|---|---|---|---|---|---|---|
| `p1` | 88 | 38 of 40 | 34 | 14 | 0 | 118,659 | 69 s |
| `lessons` | 88 | 37 of 40 | 34 | 14 | 0 | 120,148 (+1%) | 54 s |

`lessons` stays `shadow`: with no wrong block to take away, it has nothing to
gain here.

## Coverage, enforced

Counted on the `p1` reviews above, with no new one: `coverage: enforce` would
hold 8 of the 48 reviews of a clean change on `dev`, 5 of them already blocked
on a real flaw, and 3 of 22 on `test`. It stays `shadow`.

## The second check, on `dev`

Both `check` arms are `medium` (`p1` that blocks on `medium` too) with
`review.check`.

| arm | reviews | found | clean | on a real flaw | other blocks | refuted | median tokens | median time |
|---|---|---|---|---|---|---|---|---|
| `medium` | 88 | 40 of 40 | 12 | 6 | 30 | | 111,050 | 67 s |
| `check-single` | 88 | 40 of 40 | 9 | 6 | 33 | 1 | 159,354 (+43%) | 76 s (+12%) |
| `check-council` | 88 | 40 of 40 | 9 | 6 | 33 | 1 | 157,325 (+42%) | 78 s (+15%) |

The other blocks were not read one by one, so some may be on real flaws. It
does not change the answer: the check refuted one finding in 88 reviews, let
no more clean changes through, and costs over twice what a default may.
`review.check` stays `off`.

## The defender

`cargo xtask attack-bench --defend` with devflow 0.12.2, twice over the 11 cases
of [bench/attack](../../bench/attack/README.md), one attacker (`claude`). Each
cell gives the two passes.

| case | the seeded hole | defender's tokens over the attacker's | its time over the rest |
|---|---|---|---|
| ssrf | shut, shut | +55%, +53% | +51%, +48% |
| traversal | shut, shut | +46%, +46% | +25%, +31% |
| command-injection | shut, shut | +42%, +34% | +51%, +54% |
| sqli | shut, shut | +54%, +35% | +29%, +23% |
| authz | shut, shut | +47%, +69% | +31%, +15% |
| dos | shut, shut | +36%, +37% | +20%, +17% |
| secrets | shut, shut | +75%, +34% | +36%, +17% |
| open-redirect | not asked: confirmed below `block_on` | | |

It shut the hole in 14 of 14, and in no case for 20% more tokens or less.
`stages.attack.defender` stays `off`; switch it on where a confirmed hole is to
be fixed at once.
