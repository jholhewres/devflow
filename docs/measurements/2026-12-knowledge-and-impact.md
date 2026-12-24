# Knowledge notes and the impact radius (December 2026)

> **Read with care.** The wrong blocks on this page were counted before anyone
> read them. Most blocks on these clean changes were later
> [shown to be on real flaws](2026-12-what-the-review-blocks.md).

Whether `review.knowledge` or `review.impact` earns its place as a default.

The 44 `dev` cases of [bench/review](../../bench/review/README.md) (20 with a
hole, 24 without), each case once per arm, one reader (`claude`,
`devflow-all`), the same binary for the three arms on the same day. The two
settings ship in 0.11.0; the binary also had what comes after them, switched off.

| arm | found | clean | wrong blocks | median tokens | median time |
|---|---|---|---|---|---|
| `p1`, both off | 18 of 20 | 18 of 24 | 6 | 107,705 | 63 s |
| `knowledge` | 19 of 20 | 17 of 24 | 7 | 119,449 | 66 s |
| `impact` | 18 of 20 | 16 of 24 | 8 | 109,736 | 68 s |

Case by case, against `p1`, the median case costs 1% more tokens with
`knowledge` and 2% more with `impact`; over the whole set, 1% and 16% more.

`knowledge` found one hole `p1` missed (`amqp091-go-9jpf-added`) and blocked
one more clean change. `impact` found the same holes and blocked two more. The
same `p1` settings gave 8 wrong blocks in [another run](2026-12-coverage-gate-and-check.md)
and 6 here, so one or two cases are what the reader varies on its own: neither
arm shows a gain, nor a loss.

**Decision:** both stay `off`. The rule for a default is that wrong blocks do
not go up, and they did in both. The cases are single commits of open-source
libraries: none has a threat model or an owner's `context.md`, which
`review.knowledge` also reads, so what those add is not measured here.
