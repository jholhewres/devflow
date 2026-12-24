# Knowledge, impact and lessons, measured again (December 2026)

These were first decided on a count of wrong blocks that was
[mostly right blocks](2026-12-what-the-review-blocks.md). Here each of the 44
`dev` cases of [bench/review](../../bench/review/README.md) was reviewed twice
by devflow 0.12.1 and one reader (`claude`), and every block on a clean change
was checked, the same flaws known to every arm.

| arm | reviews | found | clean | on a real flaw | wrong blocks | median tokens | median time |
|---|---|---|---|---|---|---|---|
| `p1` | 88 | 38 of 40 | 34 | 14 | 0 | 118,659 | 69 s |
| `knowledge` | 88 | 39 of 40 | 31 | 17 | 0 | 122,582 (+3%) | 61 s |
| `impact` | 88 | 38 of 40 | 33 | 14 | 1 | 116,866 (-2%) | 64 s |
| `lessons` | 42 | 17 of 19 | 17 | 6 | 0 | 122,808 | 49 s |

`lessons` is half a run: the reader's account reached its usage limit, and the
other 46 reviews did not run. Its 42 are not compared with the others' 88.

**Decisions**

- `review.knowledge` may become a default: it blocked nothing wrongly, for 3%
  more tokens. Its one more find is `devalue-c4qm-added`, found in 1 of its 3
  runs so far and in none without it. That is thin, so it stays `off` until the
  `test` split says the same.
- `review.impact` stays `off`: it found nothing more. Its one wrong block is a
  finding with no proof, not one shown to be false.
- `lessons` stays `shadow`: with almost no wrong block left to take away, it
  has little to teach a review here.

The bench now asks again for a review that did not run, and says what its
reader said.
