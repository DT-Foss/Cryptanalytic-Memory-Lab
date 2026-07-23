# O1C-0182: O1C-0166 r151 K maximum and r159 fallback

O1C-0182 seals the r151 new-K-maximum event and the independently predefined
r159 fallback. One `os.pread` reads exactly 251,399 bytes: the O1C-0166 header
and receipts `0..159`, all newline-terminated, SHA-256
`886bedd189d2196a6d30d66629dee555b474e0838b11931725b9bbb947d2921a`.
Later appends are ignored; mutation or truncation fails closed.

The generator SHA-256/Git-blob-pins committed O1C-0181 at full commit
`39129961a8668c6a4cc305574536c666435250cb`, including its r143 prefix,
K-maximum chain, consumed first-GREEN event, and absolute r159 fallback. It
independently validates ACKs `0..159`, the read-only checkpoint projection
through attempt 159, and immutable PID manifest. The native PID remains
`42472`; no process signal or state change is performed.

## Exact event and fallback

The unchanged scorer uses exact `Fraction` medians and ratios. Decimal values
are display-only projections.

| Block | RP | RD | RW | K | RP/RD/RW/K guards | State |
|---|---:|---:|---:|---:|---|---|
| `144..151` | 1.4443793148 | 2.7919465272 | 0.3715386281 | 2.0081408845 | fail/pass/pass/pass | NOT_GREEN |
| `152..159` | 1.3222300136 | 2.7731025168 | 0.3826272036 | 1.9148575348 | fail/pass/pass/pass | NOT_GREEN |

At r151, exact K-squared is
`123395807334692056190681088/30599339163900592380587231`, exceeding the
pinned r143 maximum by the strictly positive exact fraction
`398106660405834390635259182972928/832325617348591480108698115955101`.
The block remains NOT_GREEN solely because RP is below `1.5`.

At r159, K-squared is
`47066826081168141571850240/12836362611329756990405177`, below the r151
maximum by exact signed delta
`-88281603629075209780859500660523008/241239237815337447549220449756413111`.
It therefore creates no new K event. Receipt 159 is nevertheless the fixed
fallback horizon and is sealed independently of that metric state.

No same-horizon comparator exists. O1C-0161 terminates at r106 and archived
O1C-0162 ends at r127. O1C-0182 opens neither trace and fabricates no r151 or
r159 scores for them.

No scientific or solver call was made. The capsule reads 251,399 live bytes
and 102,500 ACK bytes; generator runtime is validation overhead rather than a
scientific metric. Capture wall time and peak RSS separately with:

```sh
/usr/bin/time -l make all
```

The recorded post-seal run on `2026-07-23` completed `make all` in `1.13 s`
wall time with `185,565,184` bytes maximum resident set size as reported by
macOS `/usr/bin/time -l`; all 18 tests passed. These figures cover lint,
type-checking, tests, and regeneration verification, not a scientific call.

The checkpoint authorizes no process action, stop, switch, causal, predictive,
recovery, or key/bit claim. The next sparse fallback is r191. Earlier sealing
events are a natural terminal/SAT receipt or K above `2.008140884457963`.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
