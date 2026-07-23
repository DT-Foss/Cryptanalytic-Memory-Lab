# O1C-0187: O1C-0166 absolute r223 fallback

O1C-0187 seals the naturally reached absolute fixed fallback at r223. The
current layer reads exactly the 351,687-byte LIVE prefix through receipt 223,
SHA-256
`0f45b1e906f89a9461ab62b217ec4e3294daee2a9c5521390b84f682be94126c`,
and the 143,588-byte ACK prefix through ACK 223, SHA-256
`1e07e705fb4f4f8c65d9b15eb75eeed15195001107fd2db396f5caf624edd2db`.
Both reads are bounded `os.pread` calls from offset zero; later appends are
ignored and prefix mutation or truncation fails closed.

O1C-0186 is pinned at full commit
`c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8`, capsule SHA-256
`847904ea5295d8ba5269100d30cf8674bce886272e01b6e5c9b0206cf16b34c8`,
and generator SHA-256
`e0b6cb83cf20621181ae8f84eded9a4b8adb29d5a503ae386764c4fbdc2e47db`.
Commit ancestry, root tree, `scratch` tree, capsule-directory tree, blob OIDs,
and exact blob payloads are validated read-only without consulting r223.

## Exact event state

| Block | RP | RD | RW | K | State |
|---|---:|---:|---:|---:|---|
| `200..207` | 1.4409741457 | 2.8096563972 | 0.3867128274 | 2.0121238100 | NOT_GREEN |
| `208..215` | 1.4389075176 | 2.6724652049 | 0.3836211345 | 1.9609768672 | NOT_GREEN |
| `216..223` | 1.5469908604 | 2.8428008314 | 0.3744291548 | 2.0970901040 | GREEN |

The final block passes every GREEN guard, but this is a repeat GREEN: the
first-GREEN event was already consumed at r127. It remains below the r199
maximum `2.126809550829623`; its exact K-squared delta is
`-561369467077958168687462335/4471924610825255070069774264`.
Neither earlier block exceeds the maximum. Therefore the only classification
event is the absolute fixed fallback at r223—no new-maximum co-event,
terminal/SAT state, core, or recovery.

ACKs `0..223`, the checkpoint projection through attempt 223, the immutable
PID manifest, and receipt 223's generation-1921 status-0/no-core state are
validated exactly. The next absolute fallback is r255; earlier sealing occurs
only on terminal/SAT or K above the retained r199 maximum.

## Read accounting

Exact O1C-0186 regeneration is retained. It contributes:

| Nested parent layer | LIVE calls / bytes | ACK calls / bytes | Combined |
|---|---:|---:|---:|
| O1C-0186 full regeneration | 2 / 615,622 | 2 / 251,224 | 4 / 866,846 |

The O1C-0187 current layer adds one bounded LIVE and one bounded ACK read:

| Full layer accounting | LIVE calls / bytes | ACK calls / bytes | Combined |
|---|---:|---:|---:|
| Current O1C-0187 | 1 / 351,687 | 1 / 143,588 | 2 / 495,275 |
| Full regeneration | 3 / 967,309 | 3 / 394,812 | 6 / 1,362,121 |

The full-build regression test records and compares all six exact
`(path, size, offset)` calls. Unique ACK coverage is 224; full regeneration
contains 616 validation occurrences (392 nested plus 224 current).

No scientific or solver call is made, and no live-process inspection, signal,
command, state change, predictive/causal claim, or key/bit recovery claim is
authorized.

```sh
/usr/bin/time -l make all
```

Measured on the sealing host after the immutable result was written:
`make all` passed formatting, lint, Pyright (`0` errors), all `11` tests, and
immutable full-regeneration verification in `1.46 s` wall time with
`189,415,424` bytes peak RSS. These are validation costs, not scientific-call
measurements.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
