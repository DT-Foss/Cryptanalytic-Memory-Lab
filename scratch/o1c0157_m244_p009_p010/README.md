# O1C-0157 direct M244 − {P009, P010} probe

This directory contains a sealed, one-shot prospective query. The native
runner reads the same immutable A518B K4,4 Full-Round CNF and candidate used by
O1C-0155, injects the already-proven M244 blocking clause into the same CaDiCaL
3.0.0 solver before root propagation, then makes exactly one width-242
assumption query obtained by removing variables 9 and 10. The conflict limit is
4096 and the seed is 0.

The four O1C-0131 q126 rows are frozen as append-safe receipt prefixes. They are
replicated pair-drop selection evidence, not resolution antecedents that prove
the new M242 clause. Only a fresh status-20 failed-assumption core establishes a
new exact clause.

Build and exercise only the toy formulas:

```sh
make
make test
make preflight
```

Create the immutable no-solver-call preflight once all source files and the
binary are final:

```sh
python3 o1c0157_preflight.py --write-preflight
```

The scientific query is deliberately not run by the tests or preflight. A
later authorized launch is exactly:

```sh
python3 execute_o1c0157.py
```

The executor refuses existing preflight/live/stderr/result paths, reserves a
single-run lock, persists raw native stdout and stderr atomically as soon as the
process exits, then validates the receipt and writes the result atomically.
Status 20 requires a nonempty returned core contained in M242 and records its
blocking-clause SHA plus its exact marginal against the sealed 5,120-key attic.
Status 10 preserves a complete 256-bit model for later independent public
eight-block verification. Status 0 is telemetry only.
