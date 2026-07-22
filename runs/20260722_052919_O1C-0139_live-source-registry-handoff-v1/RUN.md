# O1C-0139 — checkpoint-preserving live-source registry handoff

- **Time:** 2026-07-22 05:23–05:29 CEST
- **Outcome:** `CHECKPOINT_PRESERVING_NATIVE_SELF_FEEDBACK_CLOSED`
- **Result:** [`research/O1C0139_LIVE_SOURCE_REGISTRY_HANDOFF_RESULT_20260722.json`](../../research/O1C0139_LIVE_SOURCE_REGISTRY_HANDOFF_RESULT_20260722.json)

## Hypothesis

The bounded O1C-0128 state can begin consuming a newly launched exact arm
without resetting its accumulated GSSM/vault/polyphase state and without
restarting any native Full-Round solver.

## Change

The selector now polls an explicit versioned source registry in addition to its
sealed historical patterns and accepts the O1C-0132 live-adaptive native header.
The first registry generation contains only O1C-0136. Registered paths stay
inside `research/`, must end in `_LIVE.jsonl`, and may not be duplicated or be
symlinks. A registered producer may appear after the registry entry; the next
poll discovers its inode.

## Validation and live handoff

- `py_compile`, Ruff and the selector self-test passed.
- A read-only copy of generation 396 consumed 18 O1C-0136 rows / 17 queries with
  zero writes before the live handoff.
- PID 13495 handled `SIGTERM` and exited 0. No solver or trainer was signaled.
- PID 44201 loaded the existing checkpoint and emitted generation 397 after
  ingesting those 18 rows: stream count `632 -> 650`, without a zero reset.
- Native O1C-0136 q18 then loaded generation 398 and order SHA `4fae809a...`.
  Generation 398 descends from the already O1C-0136-aware generation 397, so
  this is the first retained native self-feedback confirmation.

## Scientific boundary and next lever

O1C-0139 changes no exact clause and claims no recovered key or bit. The exact
M245 milestone remains sealed independently. Raw native solver feedback is now
continuous across registered arms; the derived two-pivot square and its exact
`+512` domain-gain receipt are still outside the coordinate state. The next
mechanism is a bounded contrast/operator-addressed receipt bank that chooses the
next double or triple corner.
