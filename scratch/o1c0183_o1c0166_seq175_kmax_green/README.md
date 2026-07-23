# O1C-0183: O1C-0166 r175 repeat-GREEN K maximum

O1C-0183 seals the r175 new-K-maximum event while keeping repeat GREEN
separate from the event classification. One `os.pread` reads exactly 276,471
bytes: the O1C-0166 header and receipts `0..175`, all newline-terminated,
SHA-256 `a8458a8941d4ef09ac77c1e6612f7b5cb73a40f6ec8b59ad299cf414bd58b7df`.
Later appends are ignored; mutation or truncation fails closed.

The generator SHA-256/Git-blob-pins committed O1C-0182 at full commit
`59c99c5a116f808b7966c6c5e9fdbb150dd0de11`, including its r159 prefix,
r151 maximum, consumed first-GREEN event, and absolute r191 fallback. It
independently validates ACKs `0..175`, the read-only checkpoint projection
through attempt 175, and immutable PID manifest. The native PID remains
`42472`; no process signal or state change is performed.

## Exact event

The unchanged scorer uses exact `Fraction` medians and ratios. Decimal values
are display-only projections.

| Block | RP | RD | RW | K | RP/RD/RW/K guards | State |
|---|---:|---:|---:|---:|---|---|
| `160..167` | 1.4471977262 | 2.4845475813 | 0.3670770505 | 1.8962150749 | fail/pass/pass/pass | NOT_GREEN |
| `168..175` | 1.6326794272 | 2.4952703605 | 0.3642224720 | 2.0184094190 | pass/pass/pass/pass | GREEN |

Block `160..167` remains below the pinned r151 maximum. At r175, exact
K-squared is `48647673539120878404365/11941078342095257061014`, exceeding the
pinned maximum by the strictly positive exact fraction
`9278785109506937126872638171299/224413778666375438284868678094602`.
That K increase is the predefined event.

Block `168..175` also passes all guards, but GREEN itself is only a state
observation. The first GREEN remains block `120..127`; a repeat GREEN does not
create another first-GREEN event.

No same-horizon comparator exists. O1C-0161 terminates at r106 and archived
O1C-0162 ends at r127. O1C-0183 opens neither trace and fabricates no r167 or
r175 scores for them.

No scientific or solver call was made. The capsule reads 276,471 live bytes
and 112,772 ACK bytes; generator runtime is validation overhead rather than a
scientific metric. Capture wall time and peak RSS separately with:

```sh
/usr/bin/time -l make all
```

The recorded post-seal run on `2026-07-23` completed `make all` in `1.12 s`
wall time with `181,714,944` bytes maximum resident set size as reported by
macOS `/usr/bin/time -l`; all 18 tests passed. These figures cover lint,
type-checking, tests, and regeneration verification, not a scientific call.

The checkpoint authorizes no process action, stop, switch, causal, predictive,
recovery, or key/bit claim. The absolute fallback remains r191. Earlier sealing
events are a natural terminal/SAT receipt or K above `2.018409419023735`.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
