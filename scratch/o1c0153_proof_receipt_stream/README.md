# O1C-0153 proof-receipt stream

This isolated experiment predicts public exact-solver proof cost before a query
is paid. Each query is represented by two causally ordered tokens:

1. `proposal`: reads O1 state but cannot update it; its output predicts
   `log1p(delta_propagations)`.
2. `receipt`: contains the completed public solver telemetry and updates the
   fixed 320-byte selective+holographic state for later proposals.

The resulting mechanism is best described as **continual proof-guided search**
(or, informally, intelligent brute-force learning): O1 does not replace the
exact solver and does not merely score complete keys. It carries a bounded
memory of the attack process and learns which exact query to pay for next. In
the current dense first stage the actionable signal is proof cost; subsequent
stages can combine it with exact coverage/gain once enough positive receipts
exist. The intended controller is therefore

`proposal -> predicted cost/utility -> exact query -> receipt -> O1 state`,

repeated without resetting the learned stream state between compatible attack
events.

The frozen corpus uses whole-process, source-disjoint splits in O1C lineage
order: O1C-0120/0126/0127 train, O1C-0130/0131 development, O1C-0136 test,
and sealed O1C-0142/0144/0146/0148 plus injected-proof O1C-0150 as late
diagnostics. The O1C-0148 versus O1C-0150 identical-M244 pair is encoded as an
explicit proof-reuse operator context; it is not inflated into a population
claim from one pair.

Commands:

```bash
python3 scratch/o1c0153_proof_receipt_stream/proof_receipt_stream.py self-test
python3 scratch/o1c0153_proof_receipt_stream/proof_receipt_stream.py inspect
python3 scratch/o1c0153_proof_receipt_stream/proof_receipt_stream.py preflight
python3 scratch/o1c0153_proof_receipt_stream/proof_receipt_stream.py run --device mps
```

`run` uses one Torch/BLAS thread, refuses to overwrite any result, enforces a
1 GB peak-RSS ceiling, never invokes a solver/CNF, and publishes its immutable
result last. Do not run it while the native exact arms need the machine.
