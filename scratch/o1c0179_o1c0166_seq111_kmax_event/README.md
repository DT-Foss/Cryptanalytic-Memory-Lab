# O1C-0179: O1C-0166 sequence-111 new-K-maximum event

O1C-0179 seals the predefined new-K-maximum event at receipt 111. One bounded
`os.pread` reads exactly 176,183 bytes: the header and receipts `0..111`, all
newline-terminated, SHA-256
`e3aa4348a1ef827b314fd99e688a9c9fc6ddf6da559532a45d3a6a86f4f982a1`.
Later appends are ignored; mutation or truncation fails closed.

The wrapper SHA-256/Git-blob-pins committed O1C-0177 at `3a2607f`, including
its nested r95 prefix. It validates ACKs `0..111`, all 112
`receipt_ingested=true` records, the read-only checkpoint projection through
attempt 111, and the immutable PID manifest. The validated native PID remains
`42472`; no process signal or state change is performed.

## Event values

The O1C-0169 scorer uses exact `Fraction` medians and ratios. Decimal values are
display-only projections.

| Block | RP | RD | RW | K | RP/RD/RW/K guards | State |
|---|---:|---:|---:|---:|---|---|
| `96..103` | 1.3321227807 | 2.0532033445 | 0.3945779830 | 1.6538195030 | fail/pass/pass/fail | NOT_GREEN |
| `104..111` | 1.4317182362 | 2.1914177201 | 0.3849106925 | 1.7712969014 | fail/pass/pass/pass | NOT_GREEN |

The exact new K-squared value is
`12856155466661570560/4097588948592090783`, strictly above the pinned prior
maximum `72846312215996126045/23789067182657418241`. This triggers the
predefined new-K-maximum event. Block `104..111` is nevertheless NOT_GREEN
solely because RP remains below `1.5`.

Reference coverage is explicit. O1C-0161 supplies a valid GREEN comparison for
`96..103`, but it terminates at receipt 106 with status 20; only receipts
`104..106` exist, so no `104..111` score is fabricated. O1C-0162 validly covers
both new blocks. All comparisons are descriptive fixed-horizon context, not
causal ranks or forecasts.

The event authorizes no GREEN classification, stop, switch, route, causal,
predictive, recovery, scientific, or key/bit claim. The next sparse observation
is the first of: a natural nonzero/terminal status or public SAT model, first
GREEN block, K above `1.7712969013969997`, or fallback r127. No background
process is created.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
