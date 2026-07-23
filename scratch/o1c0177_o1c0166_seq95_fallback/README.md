# O1C-0177: O1C-0166 fixed-r95 fallback checkpoint

O1C-0177 seals the previously scheduled fallback at receipt 95. It reads one
bounded 151,135-byte prefix (header plus receipts `0..95`, 97 newline-terminated
lines), SHA-256
`8d5d35e9429c06fcc20fa4126b3351770c90826b858447d02c59c91765f37893`.
Receipt 96 and any later append are outside the read boundary. Mutation or
truncation of the sealed prefix fails closed.

The wrapper SHA-256/Git-blob-pins committed O1C-0176 at `bc9dd2d`, including
its nested r71 prefix. It also validates the bounded ACK `0..95` prefix, all 96
`receipt_ingested=true` records, the read-only checkpoint projection through
attempt 95, and the immutable PID manifest. The native PID remains `42472` in
all validated receipt/checkpoint/PID identities; no signal or process action is
performed.

## Fixed-horizon values

The O1C-0169 scorer uses exact `Fraction` medians and ratios. Decimal values are
display-only projections of the sealed exact values.

| Block | RP | RD | RW | K | State |
|---|---:|---:|---:|---:|---|
| `72..79` | 1.4391579497 | 2.0530383534 | 0.4382957509 | 1.7189085105 | NOT_GREEN |
| `80..87` | 1.2269655112 | 2.3736375389 | 0.4380355335 | 1.7065671380 | NOT_GREEN |
| `88..95` | 1.3929906367 | 1.9353408570 | 0.3921696901 | 1.6419231689 | NOT_GREEN |

No new block is GREEN and none exceeds the pinned K maximum
`1.7499074456632` from `56..63`. The r95 classification is only the fixed
fallback event; it makes no stop, switch, causal, predictive, recovery,
scientific, or key/bit claim.

Same-horizon O1C-0161 and O1C-0162 comparisons cover all three new blocks. At
r79 and r87, O1C-0166 lies between them on K/RP/RD. At r95 it lies between them
on K/RP and below both on RD. These are fixed-horizon descriptions, not causal
ranks or forecasts; RW is load-sensitive.

The next sparse observation is the first of: a natural nonzero/terminal status
or public SAT model, the first GREEN disjoint block, a K maximum above
`1.7499074456632`, or fallback r127. No background process is created.

```sh
make check
make write       # one-time, refuses replacement
make test
make verify
```
