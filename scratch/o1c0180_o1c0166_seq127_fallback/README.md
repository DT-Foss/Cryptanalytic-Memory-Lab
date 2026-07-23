# O1C-0180: O1C-0166 sequence-127 dual event and fixed fallback

O1C-0180 seals the predefined r127 fallback without hiding the two metric
events inside the same bounded snapshot. One `os.pread` reads exactly 201,255
bytes: the header and receipts `0..127`, all newline-terminated, SHA-256
`bc586cb17108de3df1886c98f777e5d35c541f67346f436487a8a6bfe82d97ef`.
Later appends are ignored; mutation or truncation fails closed.

The generator SHA-256/Git-blob-pins committed O1C-0179 at full commit
`276325189dbb1e4c15cbdcabcb4f5742672b8c6b`, including its r111 prefix and
all prior disjoint windows. It independently validates ACKs `0..127`, the
read-only checkpoint projection through attempt 127, and immutable PID
manifest. The native PID remains `42472`; no process signal or state change is
performed.

## Exact events

The unchanged O1C-0169 scorer uses exact `Fraction` medians and ratios. Decimal
values are display-only projections.

| Block | RP | RD | RW | K | RP/RD/RW/K guards | State |
|---|---:|---:|---:|---:|---|---|
| `112..119` | 1.3246950338 | 2.4486478100 | 0.3803307196 | 1.8010307031 | fail/pass/pass/pass | NOT_GREEN |
| `120..127` | 1.5177997792 | 2.0380727864 | 0.4001840334 | 1.7588025543 | pass/pass/pass/pass | **GREEN** |

At r119, exact K-squared is
`101133353601823690735/31178281635276373533`. It exceeds the prior pinned
maximum by the strictly positive exact fraction
`3632959220976459271975/34202574953898181765701`, but the block remains
NOT_GREEN solely because RP is below `1.5`.

At r127, block `120..127` passes all four guards. Because every earlier pinned
disjoint post-baseline block is NOT_GREEN, this is O1C-0166's first GREEN
block. Receipt 127 is independently also the fixed fallback horizon; the
capsule records both facts rather than allowing either trigger to erase the
other.

The only same-horizon comparator is bounded O1C-0162 through r127. O1C-0162 is
NOT_GREEN in both blocks. O1C-0161 terminated at receipt 106, so O1C-0180 opens
none of its files and fabricates no later score. All comparisons are
descriptive, not causal ranks or forecasts.

No scientific or solver call was made. The capsule reads 201,255 live bytes,
81,956 ACK bytes, and 200,734 reference bytes; generator runtime is validation
overhead rather than a scientific metric. On the sealing host, capture wall
time and peak RSS separately with:

```sh
/usr/bin/time -l make all
```

The recorded post-seal run on `2026-07-23` completed `make all` in `1.16 s`
wall time with `180,469,760` bytes maximum resident set size as reported by
macOS `/usr/bin/time -l`; all 19 tests passed. These figures cover lint,
type-checking, tests, and regeneration verification, not a scientific call.

The checkpoint authorizes no process action, stop, switch, causal, predictive,
recovery, or key/bit claim. The next sparse fallback is r159; earlier sealing
events are a natural terminal/SAT receipt or K above `1.8010307030625372`.
The first-GREEN trigger was consumed and sealed at r127; a later GREEN block is
not another first-GREEN event.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
