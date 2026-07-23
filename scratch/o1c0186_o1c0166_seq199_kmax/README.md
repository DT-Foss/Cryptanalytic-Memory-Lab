# O1C-0186: O1C-0166 sequence-199 new K maximum

O1C-0186 seals the naturally reached predefined new-K event at r199. Its
current layer uses one bounded LIVE `os.pread` of exactly 314,079 bytes for the
O1C-0166 header and receipts `0..199`, all newline-terminated, SHA-256
`222aa6c8e4895937b3271824fa2b958f536e11924796b4dc346b4bbc5e86ad8f`.
It also uses one bounded 128,180-byte ACK read. Later appends are ignored;
mutation or truncation fails closed.

The generator pins O1C-0185 at full commit
`573ad3f0fe312432368151302fd72b977da6e22e`, SHA-256, Git blob, root tree,
`scratch` tree, capsule-directory tree, and its exact ancestry path back to
O1C-0183. A read-only `git cat-file --batch` validates the committed object
contents and tree path. The O1C-0185 generator is then executed from its pinned
bytes and must regenerate its immutable capsule exactly.

Exact parent regeneration performs its own bounded LIVE and ACK reads before
the O1C-0186 layer:

| Layer | LIVE calls / bytes | ACK calls / bytes | Combined |
|---|---:|---:|---:|
| Nested O1C-0185 regeneration | 1 / 301,543 | 1 / 123,044 | 2 / 424,587 |
| Current O1C-0186 layer | 1 / 314,079 | 1 / 128,180 | 2 / 442,259 |
| Full O1C-0186 regeneration | 2 / 615,622 | 2 / 251,224 | 4 / 866,846 |

The current layer uniquely covers ACK sequences `0..199`. Full regeneration
has 392 ACK validation occurrences: 192 in nested O1C-0185 plus 200 in the
current layer. It validates the checkpoint projection through attempt 199, the
immutable PID manifest, and receipt 199's status-0/no-core identity. No
live-process inspection, signal, command, or state change is performed.

## Exact event state

| Block | RP | RD | RW | K | RP/RD/RW/K guards | State |
|---|---:|---:|---:|---:|---|---|
| `192..199` | 1.4706810830 | 3.0756626421 | 0.3762801364 | 2.1268095508 | fail/pass/pass/pass | NOT_GREEN |

The block fails GREEN solely because RP remains below `1.5`. Its exact
K-squared is
`919786329448894273372160/203343243489689663062467`, exceeding the previous
r175 maximum by
`670107540447172511011707620105/1491307553845261586899675354914`.
Therefore the predefined new-K event fires independently of GREEN, and the new
pinned maximum is `2.126809550829623`.

No same-horizon comparator exists: O1C-0161 terminates at r106 and archived
O1C-0162 ends at r127. O1C-0186 opens neither trace and fabricates no score.
No scientific or solver call was made.

Capture validation wall time and peak RSS separately with:

```sh
/usr/bin/time -l make all
```

Measured on the sealing host after the corrected immutable result was written:
`make all` passed formatting, lint, Pyright (`0` errors), all `21` tests, and
immutable regeneration verification in `1.34 s` wall time with `189,497,344`
bytes peak RSS. These are validation costs, not scientific-call measurements.

The checkpoint authorizes no process action, stop, switch, causal, predictive,
recovery, or key/bit claim. The fixed fallback remains absolute r223 and is not
reset by the r199 event. Earlier sealing events are a natural terminal/SAT
receipt or K above `2.126809550829623`.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
