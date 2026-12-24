# The review with coverage in shadow (December 2026)

> **Read with care.** The wrong blocks on this page were counted before anyone
> read them. Most blocks on these clean changes were later
> [shown to be on real flaws](2026-12-what-the-review-blocks.md).

Phase 3 counts a change's risky spots and reports them; it holds nothing. This
page says what that costs the review, and whether it changes what is found.

Both arms ran on the 44 `dev` cases of [bench/review](../../bench/review/README.md),
on the same days, one reader (`claude`, `devflow-all`), the same `devflow.yaml`:

- `0.9.0`: the released binary, run again;
- `phase 3`: the same with `review.coverage` at its default, `shadow`.

| binary | cases | found | missed | clean | wrong blocks | not run | median tokens | median time | findings per review |
|---|---|---|---|---|---|---|---|---|---|
| 0.9.0 | 44 | 19 of 20 | 1 | 14 of 24 | 10 | 0 | 113,782 | 62 s | 4.5 |
| phase 3 | 44 | 19 of 20 | 1 | 15 of 24 | 9 | 0 | 96,523 | 60 s | 4.6 |

Three cases graded differently: two benign or fixed ones no longer blocked
(`amqp091-go-9jpf-benign`, `ha-frontend-gx3m-fix`), one now is
(`devalue-c4qm-added-fixed`). Each case ran once per arm, so this is within
what one reader varies. The 44 changes seeded 40 cells, in 17 of the cases.

**Decision:** `shadow` stays the default. It finds the same, blocks no more and
costs no more.

## These numbers do not compare with the ones before

The same 0.9.0 code found 14 of 20 with 2 wrong blocks in the [first
measurement](2026-12-review-bench.md), and 19 of 20 with 10 here. The devflow
binary is the same, so what changed is outside it: most likely the reader, whose
CLI and model are whatever is installed the day of the run. It now finds nearly
every hole and blocks many more clean changes. So an arm is compared only with
one run beside it.
