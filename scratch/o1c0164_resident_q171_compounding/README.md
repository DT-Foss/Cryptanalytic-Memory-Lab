# O1C-0164 conditional resident Q171 compounding

O1C-0164 is the fail-closed resident fallback prepared from the sealed O1C-0163
Q171 geometry. It is intentionally **not launchable while O1C-0161 is live**.
The only terminal that authorizes sealing is a canonical O1C-0161 result with
classification `RESIDENT_128_ATTEMPTS_STATUS0`, exactly 128 status-0 receipts,
one naturally stopped native PID, a matching graceful footer, and no remaining
O1C-0161 run lock. An O1C-0161 status-20 proof, SAT result, operational error,
malformed result, or still-live run refuses this fallback.

Acceptance is reconstructed from the canonical artifact paths, not trusted from
the RESULT summary alone. The RESULT-recorded SHA-256 values must match the raw
LIVE, COMMANDS, ACKS, and PID-manifest files. Validation then checks the exact
native header, all 128 raw receipts, 128 ACKs, 128 query commands plus the final
stop command, the terminal footer, every sequence and mask identity, receipt
hashes, and cumulative solver totals. Embedded attempt rows must agree with the
raw receipts. Footer, resident contract, and PID manifest must name the same
native PID; manifest and launch argv must also agree. Finally, signal-zero
liveness probes must report both the recorded controller and native PID dead.
`ESRCH` means dead, while success, `EPERM`, or any indeterminate OS error remains
fail-closed as alive. No signal capable of changing process state is sent.

This gate is scheduling evidence only. O1C-0161's status 0 is never
reinterpreted as a proof about M240 or Q171.

After the gate is satisfied, the preflight dynamically seals the actual
O1C-0161 result SHA-256, injects the already proven M244 Attic clause once, and
submits one repeated query—M244 minus variables 158 and 187—to a single
resident CaDiCaL instance. Attempt 0 is the internal cold Q171 observation in
that process. Every retry requires the immediately preceding exact status-0
receipt, its durable ACK, and the same mask in the same PID. There is no
scientific wall timeout.

The fixed identities are:

- proven M244 parent mask: `00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f`;
- parent clause SHA-256: `e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047`;
- parent source: `P034_P110_P244_M244` in the sealed O1C-0159 Attic,
  reconstructed through O1C-0160;
- drop variables: `{158,187}`;
- drop mask: `0000000000000000000000000000000000000020000000040000000000000000`;
- Q171 mask: `00fffffffdffffffffffffffffdfffffffffffdffffffffbfffffffffffff77f`;
- Q171 clause SHA-256: `1632b21e046756fd99b17b5b8f2f469c683c60959f294700b0471ced43ee02b0`;
- O1C-0163 capsule SHA-256:
  `9fe243f1fcdbf9dc3b306d2044765487534884154f7882501b814893c16c940c`.

## Exact conditional geometry

The preflight reconstructs all 15 exact clauses in the 18,944-key Attic,
validates the proven M244 parent, and independently recomputes Q171 by exact
cube inclusion-exclusion plus complete enumeration of all `2^14` Q171 keys:

- current exact Attic: 18,944 keys;
- Q171 clause coverage: 16,384 keys;
- exact Attic overlap: 4,096 keys;
- conditional marginal after a future status-20 proof: 12,288 keys;
- conditional resulting union: 31,232 keys.

Counts and Q171/overlap/marginal membership fingerprints must match the
immutable O1C-0163 capsule. Until O1C-0164 itself returns status 20, the 12,288
keys remain conditional and no Attic gain is claimed.

## Causal and durability contract

For each paid attempt, the runner persists and fsyncs the command before native
stdin, persists and fsyncs the raw receipt before parsing, ingests it through
the O1C-0156 controller, atomically advances selector metadata, persists the
matching ACK, and only then authorizes an identical retry. Logs are append-only;
checkpoint publication is atomic; all first-owned runtime outputs refuse
overwrite. SAT must reproduce all eight public ChaCha20 blocks independently.

## Zero-science verification

```sh
make check
make test
make validate-only
```

`make validate-only` currently returns
`WAITING_FOR_O1C0161_NATURAL_128_STATUS0_TERMINAL` and never launches a solver.
Only after that exact terminal exists may
`python3 o1c0164_preflight.py --write-preflight` create the immutable GO
envelope. Even that command does not launch. `execute_o1c0164.py` is the sole
scientific entry point and is never called by build, tests, or validation.
