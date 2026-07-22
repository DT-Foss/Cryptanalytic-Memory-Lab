# O1C-0143 continual exact router

This is the thin second decision of the bounded O1 exact-search loop. It
rebuilds the O1C-0140 10,296-byte state, ingests the sealed O1C-0142 `+512`
semantic receipt, extends the external exact-clause attic from 3,584 to 4,096
keys, and ranks only the four remaining one-query square completions.

It does not read a CNF or live solver stream, launch a solver, touch a target,
or claim a recovered bit/key. Its successor specification uses the native
`query-limit=512` contract with the boundary-control FD, so an executor can
stop after the emitted q0 without starting q1.

Run from the repository root:

```sh
python3 scratch/o1c0143_continual_exact_router/continual_exact_router.py \
  --validate-only
python3 scratch/o1c0143_continual_exact_router/continual_exact_router.py \
  --write-preflight
```

`GO` is a conditional operator selection, not a new exact-gain result.
