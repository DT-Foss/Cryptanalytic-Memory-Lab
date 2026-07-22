# O1C-0158 resident M242 compounding

O1C-0158 is the persistent discriminator for the immutable cold O1C-0157
result (`c7b463cb...`, status 0). It injects the already-proven M244 clause once,
then submits exactly the same M242 assumption query—M244 minus variables 9 and
10—to one resident CaDiCaL PID. A retry is authorized only immediately after the
preceding identical query returned status 0. Status 20 or SAT ends the query
loop; 128 consecutive status-0 receipts end it gracefully.

This package does not claim that every learned clause survives a solve. Its
tested mechanism is the resident solver state that CaDiCaL actually retains:
the surviving learned-clause database and heuristic state. It makes no
cross-query-transfer claim.

## Causal and durability contract

For every attempt, the runner performs this exact sequence:

1. append and `fsync` the canonical command before writing it to native stdin;
2. append and `fsync` the raw native receipt before parsing or validating it;
3. ingest the receipt through the O1C-0156 explicit-mask controller;
4. atomically publish a strictly advancing private selector generation;
5. append and `fsync` the matching ACK;
6. only then construct the next same-mask retry.

The command, native, ACK, and stderr logs are append-only. PID manifest,
checkpoint, preflight, and result use exclusive creation or atomic replacement.
Any pre-existing owned output refuses a new launch. There is no scientific wall
timeout.

Each attempt records delta and cumulative conflicts, decisions, propagations,
native query wall time, round-trip and controller time, PID-bound RSS, and the
conditional 64-slot normalizer receipt. Load, query, and control/IO wall time
remain separate.

On status 20, the returned exact failed-assumption core is projected against the
sealed 5,120-key attic using the per-clause candidates from O1C-0157. On SAT,
the complete model must independently reproduce all eight public ChaCha20
blocks before the result may claim recovery.

## Zero-science verification

The tests use `toy_explicit_mask_resident.py`, a protocol-only process that
never opens a CNF. They cover multiple authorized retries in one PID, mandatory
receipt→ACK→command causality, the status-20 and SAT terminal paths, the
128-status0 cap, raw receipt persistence on malformed output, and duplicate-run
refusal.

```sh
make check
make test
python3 o1c0158_preflight.py --validate-only
```

`--write-preflight` creates the immutable launch envelope once. It does not
start the native binary. `execute_o1c0158.py` is the only scientific entry point
and must not be invoked as part of build, test, or preflight validation.

