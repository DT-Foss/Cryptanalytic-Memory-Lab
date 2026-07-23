# O1C-0185: O1C-0166 sequence-191 fixed fallback

O1C-0185 seals the naturally reached r191 fixed fallback. One `os.pread`
reads exactly 301,543 bytes: the O1C-0166 header and receipts `0..191`, all
newline-terminated, SHA-256
`1a78253b007c089ab538213016e7223dbf231eea39817dc4b4c9e67084f6b8b9`.
Later appends are ignored; mutation or truncation fails closed.

The generator SHA-256/Git-blob-pins committed O1C-0183 at full commit
`7fca50f88f43861d4056abb665431d5e96d41a03`, including its r175 prefix,
K maximum, consumed first-GREEN event, and absolute r191 fallback. It validates
ACKs `0..191`, the checkpoint projection through attempt 191, immutable PID
manifest, and receipt 191's status-0/no-core identity. No process signal or
state change is performed.

## Exact fallback state

| Block | RP | RD | RW | K | RP/RD/RW/K guards | State |
|---|---:|---:|---:|---:|---|---|
| `176..183` | 1.4278826523 | 2.6662814942 | 0.3774221949 | 1.9511886356 | fail/pass/pass/pass | NOT_GREEN |
| `184..191` | 1.4367405044 | 2.6507046740 | 0.3793737776 | 1.9515057700 | fail/pass/pass/pass | NOT_GREEN |

Both blocks remain below the pinned K maximum `2.018409419023735` and fail
GREEN solely because RP remains below `1.5`. At r191, exact K-squared is
`29951979169012565346304/7864766724874327092171`, with signed delta
`-15319844288702192050940284127/57679743003758272183010768082` from the
pinned maximum. Therefore no metric event fires. Receipt 191 nevertheless
fires the fixed fallback independently of metric state.

No same-horizon comparator exists. O1C-0161 terminates at r106 and archived
O1C-0162 ends at r127. O1C-0185 opens neither trace and fabricates no scores.

No scientific or solver call was made. Capture validation wall time and peak
RSS separately with:

```sh
/usr/bin/time -l make all
```

Measured on the sealing host after the immutable result was written:
`make all` passed formatting, lint, Pyright (`0` errors), all `18` tests, and
immutable regeneration verification in `1.24 s` wall time with `183,795,712`
bytes peak RSS. These are validation costs, not scientific-call measurements.

The checkpoint authorizes no process action, stop, switch, causal, predictive,
recovery, or key/bit claim. The next sparse fallback is r223. Earlier sealing
events are a natural terminal/SAT receipt or K above `2.018409419023735`.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
