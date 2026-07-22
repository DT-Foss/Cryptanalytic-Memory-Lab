# O1C-0161 resident M240 compounding

O1C-0161 is the direct resident continuation of the proven O1C-0158 M242
result (`611b19f...`). It injects that exact M242 clause once, then submits the
same M240 assumption query—M242 minus variables 225 and 246—to one resident
CaDiCaL PID. Attempt 0 is the internal cold M240 observation in that eventual
process. An immediate identical retry is authorized only after the preceding
receipt returned status 0; a later status 20 is therefore resident same-query
compounding. Status 20 on attempt 0 is a direct exact M240 result. SAT or status
20 ends the query loop; 128 consecutive status-0 receipts end it gracefully.

The private initial selector order is frozen from the strongest available O1
evidence at generation 1698. Its immutable order SHA-256 is
`878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751`.
The selection breadcrumb also pins O1C-0155 Q062's status-0 milestone
(`5294d896...`). Execution never reads the mutable live selector.

## Exact attic projection

The preflight independently reconstructs the 15 exact clauses promoted by
O1C-0160 and enumerates every assignment in the complete 18-coordinate union.
For the target M240 clause, the sealed projection is:

- current O1 Attic: 18,944 assignments;
- target M240 clause: 65,536 assignments;
- overlap: 16,384 assignments;
- target marginal: 49,152 assignments;
- projected combined Attic: 68,096 of 262,144 assignments.

The O1C-0160 attic capsule is pinned at commit `a920f5c` with capsule SHA-256
`7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb`.
Every count and ordered/full-key membership fingerprint is recomputed during
preflight validation rather than copied from that capsule.

## Causal and durability contract

For every paid attempt, the runner performs this sequence:

1. append and `fsync` the canonical command before native stdin receives it;
2. append and `fsync` the raw native receipt before parsing or validation;
3. ingest the receipt through the O1C-0156 explicit-mask controller;
4. atomically publish a strictly advancing private selector generation;
5. append and `fsync` the matching ACK;
6. only then construct an authorized identical retry.

The command, native, ACK, and stderr logs are append-only. PID manifest,
checkpoint, preflight, and result use exclusive creation or atomic replacement.
Any pre-existing owned output refuses a new launch. There is no scientific wall
timeout. A malformed paid receipt remains durable and terminates without an ACK
or another command.

Each attempt records delta and cumulative conflicts, decisions, propagations,
native query wall time, round-trip and controller time, PID-bound RSS, and the
conditional 64-slot normalizer receipt. Load, query, and control/IO wall time
remain separate.

On status 20, the exact returned failed-assumption core is projected against
the sealed attic. On SAT, the complete model must independently reproduce all
eight public ChaCha20 blocks before the result may claim recovery.

## Zero-science verification

The tests use `toy_explicit_mask_resident.py`, a protocol-only process that
never opens a CNF. They cover authorized same-mask retries in one PID, strict
receipt→ingest→generation→ACK→command causality, direct and compounded status-20
classification, SAT public verification, the 128-status0 cap, durable malformed
paid receipts, and duplicate-run refusal.

```sh
make check
make test
make validate-only
```

`python3 o1c0161_preflight.py --write-preflight` creates the immutable launch
envelope once. It does not start the native binary. `execute_o1c0161.py` is the
only scientific entry point and must not be invoked during build, test, or
preflight validation.
