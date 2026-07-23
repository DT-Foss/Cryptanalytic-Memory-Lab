# O1C0232 r223 causal-persistence capsule

This package seals the exact O1C0213 treatment and committed O1C0167 matched
control through receipt r223.

The nested primary endpoint remains the predeclared r192..r199 block with the
exact classification
`PROSPECTIVE_FIRST_BLOCK_CAUSAL_ASSUMPTION_ORDER_IMPROVEMENT`. The top-level
classification is
`PROSPECTIVE_R223_CAUSAL_ASSUMPTION_ORDER_PERSISTENCE`.

The r200..r223 extension is prospective persistence evidence only. It is not a
second primary endpoint, does not reselect the primary endpoint, and is not a
generalization test. Structural conflicts, decisions, and propagations support
the bounded causal claim; wall time remains descriptive and load-sensitive.
The package makes no core, model, key, bit, or recovery claim.

The immutable capsule is
`O1C0232_O1C0213_R223_CAUSAL_PERSISTENCE_20260724.json`. Its `frozen/`
directory contains exact primary prefixes, exact persistence suffixes, stable
CP200/CP224 projections, the byte-exact historical full CP224 document, an
auxiliary physical CP224 prefix, and the committed control parent evidence.
The capsule is 62,123 bytes with SHA-256
`5ea56ddf0b075d316f3738a144aff8417059484ca98061e9f87d40f81aa6e0cd`.

Run:

```sh
make verify
make test
make lint
```

`generate_capsule.py --verify` rebuilds the capsule deterministically from the
0444 frozen evidence and compares every byte. `materialize_sealed.py` is the
fail-closed post-Git helper: it validates all sizes and SHA-256 seals before
restoring every evidence artifact and the capsule to mode 0444.
