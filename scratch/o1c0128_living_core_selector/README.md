# O1C-0128 Living Core Selector

This is the direct live bridge from exact-core solver provenance to the next
solver order. It tails the immutable O1C-0120 transcript and every existing or
new O1C-0126/O1C-0127 `*_LIVE.jsonl` file. There is no wall-clock timeout.

The state remains fixed-size: five 256-coordinate banks, four 16-dimensional
polyphase traces, online telemetry moments, source cursors, and a checkpointed
deterministic tie stream. Exact status-20 reductions enter a non-decaying bit
vault; resource-censored status-0 rows update only the decaying telemetry
trace. No target, reveal, historical key, or emitted SAT model is read.

Run once or attach continuously:

```sh
python3 scratch/o1c0128_living_core_selector/living_core_selector.py
python3 scratch/o1c0128_living_core_selector/living_core_selector.py --follow
```

The live solver artifact is
`research/O1C0128_LIVING_CORE_SELECTOR_ORDER_20260722.txt`. It is a complete
one-based permutation and can be passed directly to the native shrinker:

```sh
cadical-full256-core-shrinker ... \
  --order research/O1C0128_LIVING_CORE_SELECTOR_ORDER_20260722.txt
```

Every coordinate has a strictly positive epsilon-floor attention probability.
Learned exact/telemetry coherence leads the ordering; deterministic tempered
Gumbel priority breaks ties and keeps exploration alive reproducibly.

## O1C-0130 paid exact arm

Generation 19 was coherently frozen after 170 streamed rows. The committed
learned deletion order is consumed with a separate natural feed order by the
O1C-0127 dual-order native. Run the paid arm in the foreground:

```sh
PYTHONPATH=src:scratch python3 \
  scratch/o1c0128_living_core_selector/o1c0130_paid_arm/run_paid_arm.py
```

The runner has no wall timeout, fsyncs every complete native JSONL row, and
publicly verifies every SAT key before accepting it. A read-only preflight is
available with `--validate-only`.
