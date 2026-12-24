# What the review blocks on a clean change (December 2026)

Earlier pages count 2 to 20 "wrong blocks" in 24 clean changes. A change was
called clean when it had none of its group's weakness, and any block on it was
called wrong. Nobody had read what those blocks said.

The bench now keeps what blocked. Each block on a clean change was checked, by
running the code at that commit or reading it there, and by what the project
did later at that place. devflow 0.12.1, the arm `p1`, one reader (`claude`).

| split | reviews | holes found | clean changes reviewed | blocked | on a real flaw | with no proof |
|---|---|---|---|---|---|---|
| `dev`, each case twice | 88 | 38 of 40 | 48 | 14 | 13 | 1 |
| `test`, once, never read before | 40 | 16 of 18 | 22 | 6 | 4 | 2 |

So of 70 reviews of a clean change, 17 were blocked on a flaw that is there and
3 on one not shown to be. Each real flaw is in its case's manifest under
`known`, with how it was shown. The upstream project later changed the same
place in most of them.

What this does not say:

- The one who judged is the maintainer's agent, not a second person. What had
  no proof counts as wrong, however likely.
- A flaw found in a clean change's new file may be older than the change.
- 4 cases of 44 changed grade between the two passes: one run says little of a
  difference of one or two.
- Three cases were missed. `devalue-c4qm-added` was missed both times, and in
  every earlier run: the reader does not see it. `commonmark-hxv8-added` and
  `coredns-m6vx-added` were missed once each, in one pass.

**What changes.** The rule for a default, that wrong blocks do not go up, was
applied to a count that was mostly right blocks. `review.knowledge` and
`review.impact` were held back by it, and `lessons: inject` judged on it, on a
difference of one or two. None becomes a default from this page: each is to be measured again,
with its blocks judged and its cases repeated.
