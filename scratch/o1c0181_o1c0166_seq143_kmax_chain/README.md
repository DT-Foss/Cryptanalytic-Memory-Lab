# O1C-0181: O1C-0166 r135/r143 new-K-maximum chain

O1C-0181 seals two chronological new-K-maximum events found in the same
bounded snapshot. One `os.pread` reads exactly 226,327 bytes: the O1C-0166
header and receipts `0..143`, all newline-terminated, SHA-256
`913f11348081bde0069ec496903bc92efe15554219f01833847a34d1a7ad9e9a`.
Later appends are ignored; mutation or truncation fails closed.

The generator SHA-256/Git-blob-pins committed O1C-0180 at full commit
`b4dfcd6f0f221a2e08044ad3c3de3aa72750cd3b`, including its r127 prefix,
first-GREEN result, exact prior K maximum, and absolute r159 fallback. It
independently validates ACKs `0..143`, the read-only checkpoint projection
through attempt 143, and immutable PID manifest. The native PID remains
`42472`; no process signal or state change is performed.

## Exact chain

The unchanged scorer uses exact `Fraction` medians and ratios. Decimal values
are display-only projections.

| Block | RP | RD | RW | K | RP/RD/RW/K guards | State |
|---|---:|---:|---:|---:|---|---|
| `128..135` | 1.4676140445 | 2.4196197047 | 0.3934162297 | 1.8844277277 | fail/pass/pass/pass | NOT_GREEN |
| `136..143` | 1.5101741793 | 2.3535850842 | 0.3872868537 | 1.8852913364 | pass/pass/pass/pass | GREEN |

At r135, exact K-squared is
`229467039211416465428480/64619164770023415217863`, exceeding the pinned
r119 maximum by the strictly positive exact fraction
`126773435083628505650546285/412464128727059459335619529`. The block remains
NOT_GREEN solely because RP is below `1.5`.

At r143, exact K-squared becomes
`5077881251752040202240/1428649182277956329197`. It exceeds the r135 maximum
by
`5722272498735899110130094080/1757691103120674581979006572373` and passes all
four guards. GREEN is a state observation, not another first-GREEN event: the
first GREEN remains block `120..127` and was sealed by O1C-0180.

No same-horizon comparator exists. O1C-0161 terminates at r106 and archived
O1C-0162 ends at r127. O1C-0181 opens neither trace and fabricates no r135 or
r143 scores for them.

No scientific or solver call was made. The capsule reads 226,327 live bytes
and 92,228 ACK bytes; generator runtime is validation overhead rather than a
scientific metric. Capture wall time and peak RSS separately with:

```sh
/usr/bin/time -l make all
```

The recorded post-seal run on `2026-07-23` completed `make all` in `1.13 s`
wall time with `183,353,344` bytes maximum resident set size as reported by
macOS `/usr/bin/time -l`; all 18 tests passed. These figures cover lint,
type-checking, tests, and regeneration verification, not a scientific call.

The checkpoint authorizes no process action, stop, switch, causal, predictive,
recovery, or key/bit claim. The absolute fallback remains r159. Earlier sealing
events are a natural terminal/SAT receipt or K above `1.8852913363595016`.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
