# O1C-0171: paid live M244 exact-union promotion

O1C-0171 performs zero solver, ChaCha, reveal, page, or process operations. It
promotes six already-paid, accepted `status=20` M244 rows into the exact O1
Attic, using the immutable O1C-0170 71,680-key capsule as its baseline.

The still-live transcript files are not treated as immutable. For every source,
the exact byte prefix from its header through its paid row is pinned by length
and SHA-256. Later appends are allowed; mutation or truncation of any paid
prefix is rejected. Manifests, prelaunch records, CNFs, native executables,
sources, candidates, masks, exact-core semantics, and clause fingerprints are
also hard-gated.

The generator reconstructs all 18 O1C-0170 clauses from its exported exact
inventory, explicitly enumerates every complete 256-bit key in each clause's
entire falsifying subcube, and forms real global Python sets. No overlap formula,
count-only shortcut, or solver supplies the result.

Sequential exact gains:

- O1C-0127 CORE_HASH q249: +3,072;
- O1C-0127 WORD_BITPLANE q249: +3,072;
- O1C-0130 living-order q249: +1,536;
- O1C-0131 P034 q250: +2,048;
- O1C-0131 P110 q250: +2,048;
- O1C-0131 P244 q251: +2,048.

This promotes 13,824 exact complete keys, taking the Attic from 71,680 to
85,504. The final full-key-set SHA-256 is
`b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b`.

O1C-0136 adaptive q248 is independently verified as an exact M244 clause, then
audited against the final union: coverage 4,096, overlap 4,096, marginal zero.
It is deliberately not counted as a positive promotion.

Commands:

```sh
make test
make write
make verify
```

`make write` is one-shot. The timestamped capsule is created atomically,
read-only (`0444`), and never replaced.
