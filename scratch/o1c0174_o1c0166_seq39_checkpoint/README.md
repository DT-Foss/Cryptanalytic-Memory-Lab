# O1C-0174: O1C-0166 sequence-39 prefix checkpoint

O1C-0174 is a descriptive, zero-scientific-call checkpoint of the already-paid
O1C-0166 LIVE prefix through `command_sequence=39`. It touches no command, ACK,
selector, process, or existing artifact.

The live reader performs one `os.pread` of exactly 63,703 bytes at offset zero:
the header plus 40 contiguous status-0 receipts `0..39`. It records no current
whole-file size or SHA and never reads beyond receipt 39. Later appends therefore
cannot affect the checkpoint; prefix mutation or truncation fails closed.

Primary prefix identities:

- header plus receipts `0..39`:
  `dd22003742a6ada4f316ab3c8cb2a2478ce32dd172c31ab9f063ff20de2913d9`;
- receipt 39 line:
  `7d072e8feaf09183924cbeef28d6de0152992fadb1784a23f1a255dee77a3dbc`;
- disjoint block `32..39`:
  `fd2b3d00e1a6244b1f5de49dc1ee3b6af5ca77f5d3fb9fd9276f048313f24c8d`.

## Pinned shared implementation

Protocol validation and exact-rational scoring are reused from committed
O1C-0173 rather than copied again. O1C-0174 pins:

- O1C-0173 capsule
  `126e00285f2d143c8bd850cf4fce9b7ab4783f85c0009ffe1c16dc9da5f20aa0`;
- O1C-0173 generator
  `f0a36e9582aeb6dd1473a2ccddaf96d53ce29796f2357d32b2e7697ac3810712`;
- source commit `b28ed9b50475ba78f1c5473ebb971baedc2a117a`.

The SHA-verified generator is compiled and executed only in memory, without an
import cache or bytecode file. Its first four score windows must reproduce the
committed O1C-0173 capsule exactly before the fifth window is accepted.

## Sequence-39 result

Block `32..39` gives:

- `RP = 1.5220651446680435`;
- `RD = 1.427609253634344`;
- `RW = 0.7221161091817897`;
- `K = 1.474080827214843`.

Only the productive `RP >= 1.5` threshold passes; the separate load-sensitive
`RW <= 1.25` cost guard also passes. `RD >= 2` and `K >= 1.75` fail, so the
block is not green.

The disjoint post-baseline K path is strictly monotone:

```text
0.8990342510 -> 1.2448221907 -> 1.3221992676 -> 1.4740808272
```

Blocks `24..31` and `32..39` are consecutive RP-passing, good-RW blocks. This
is a strengthening breadcrumb, not a positive or negative routing gate.

## Same-horizon comparator

The optional comparator is also zero-call and prefix-isolated. It uses the
sealed O1C-0169 reference capsule and analyzer, then reads only header plus
receipts `0..39` from the archived O1C-0161 and O1C-0162 traces. Exact source
prefix hashes are embedded in the capsule; later archived rows are not read.

At block `32..39`:

| Trace | K | RP | RD | RW |
|---|---:|---:|---:|---:|
| eventually successful O1C-0161 | 1.7060944631 | 1.5538018998 | 1.8733136557 | 0.9694989540 |
| live O1C-0166 | 1.4740808272 | 1.5220651447 | 1.4276092536 | 0.7221161092 |
| terminal-negative O1C-0162 | 1.1242367576 | 1.2542877149 | 1.2138294394 | 1.0975381796 |

O1C-0166 lies strictly between both references on K, RP, and RD. RP is already
near the successful reference; RD is the main remaining component gap. RW is
load-sensitive and is not treated as a causal rank.

All interpretations are descriptive only. O1C-0174 claims no prediction,
causal guarantee, key recovery, negative horizon, stop, switch, or routing
action. The positive reference first achieved adjacent double-green only after
sequence 55.

## Commands

```sh
make check
make test
make write
make verify
```

`make write` atomically publishes the timestamped capsule at exact mode `0444`
and refuses replacement.
