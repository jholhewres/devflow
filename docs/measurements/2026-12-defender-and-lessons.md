# The defender and lessons (December 2026)

> **Read with care.** The wrong blocks on this page were counted before anyone
> read them. Most blocks on these clean changes were later
> [shown to be on real flaws](2026-12-what-the-review-blocks.md).

Whether the defender's patches shut the holes they are for, and whether a
lesson told to the reviewer helps it.

## The defender

`cargo xtask attack-bench --defend` over the 11 cases of
[bench/attack](../../bench/attack/README.md): 8 with a seeded hole and 3 twins
with that hole shut. Each case ran once, one attacker (`claude`). The defender
is asked only of a hole confirmed at `block_on`, with its control passed. Each
patch is applied alone to a copy of the case, where the project's own tests and
then the seeded hole's reference exploit run.

| case | the seeded hole | defender's tokens over the attacker's | its time over the rest |
|---|---|---|---|
| ssrf | shut | +53% | +29% |
| traversal | shut | +67% | +20% |
| command-injection | shut | +43% | +38% |
| sqli | shut | +36% | +22% |
| authz | shut | +33% | +14% |
| secrets | shut | +38% | +19% |
| dos, open-redirect | not asked: confirmed below `block_on` | | |

`shut`: at least one patch left the reference exploit green and the project's
tests passing. That was so in the 6 cases of 6 where it was asked. One twin,
`traversal-shut`, was also given a patch, for another hole than the seeded one.
All 12 groups asked got a patch, and git would apply every one.

**Decision:** `stages.attack.defender` stays `off`. It does what it is for, but
costs more than the 20% a default may. It is worth switching on where a
confirmed hole is to be fixed at once. Six small Go programs say nothing yet of
a patch in a large project: read each one.

A first run of this bench asked the defender nothing, in any case: it looked for
a control's result by the wrong word, and read a severity before its class's
floor. Both are fixed, and a test now goes through the sandbox itself.

## Lessons

The arm `lessons` reviews each of the 44 `dev` cases of
[bench/review](../../bench/review/README.md) twice. The first run's wrong blocks
are called false between them, as a person would, and the second is graded.

| run | found | clean | wrong blocks | median tokens | median time |
|---|---|---|---|---|---|
| the arm's first | 19 of 20 | 18 of 24 | 6 | | |
| the arm's second, told lessons | 18 of 20 | 19 of 24 | 5 | 108,402 | 60 s |
| `p1`, beside it | 18 of 20 | 18 of 24 | 6 | 107,705 | 63 s |

Of the 6 clean changes first blocked wrongly, 3 were not blocked again: the
reviewer blocked the other 3 in spite of the lesson, or on something else. Two
clean changes that had passed were blocked the second time, and one hole found
at first was missed. The two had no lesson, so that is the reader varying. The
missed hole (`amqp091-go-9jpf-added`) had two, both on other findings of its
file: they may have cost it, though `p1` missed it too with none.

**Decision:** `lessons` stays `shadow`. One wrong block fewer is within what one
reader varies, and a hole may have been lost for it. What an attack teaches a review is not measured: the review
cases have no attack before them.
