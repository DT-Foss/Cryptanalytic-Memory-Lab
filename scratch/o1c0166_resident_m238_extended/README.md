# O1C-0166 alternative-coordinate M238 cold successor

O1C-0166 is a fail-closed cold successor to O1C-0162. It is launchable only
after O1C-0162 naturally stops with classification
`RESIDENT_128_ATTEMPTS_STATUS0`: exactly 128 status-0 receipts, a durable ACK
for each receipt, a matching graceful footer, immutable result/artifact hashes,
no running lock, and dead recorded controller and native PIDs. A status-10 or
status-20 terminal, an operational-failure result, malformed evidence, a live
process, or altered evidence permanently refuses this path.

O1C-0162 is only the terminal gate. O1C-0166 starts one fresh native PID and
one fresh CaDiCaL instance. No O1C-0162 learned clause, heuristic, resident
proof state, or in-memory data is retained, and O1C-0162 status 0 is not
promoted to a clause. The only injected scientific parent is O1C-0161's proven
exact M240 clause. The new process may receive at most the native limit of 512
identical M238 queries, with no external scientific wall timeout.

The sealed identities are:

- proven M240 mask: `00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f`;
- proven M240 clause SHA-256: `609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558`;
- alternative drop variables: `{25,235}`;
- drop mask: `0000000100000000000000000000000000000000000000000000000000040000`;
- target M238 mask: `00fcfffefdffffffffffffffffdffffffffffffffffffffffffffffffefbd77f`;
- target clause SHA-256: `a79dd7b20e4ef232df1baa9b9b94692850f7af0fb7a9721ea64705812d68592d`.

## Frozen selection and exact projection

The immutable selector begins `9,10,225,251,246,252,25,235`. Coordinates
`9,10,225,246` are already free in the proven M240 clause. O1C-0162 exhausted
the still-active pair `{251,252}` at frozen ranks 4 and 6 without proof. The
next disjoint active pair is therefore `{25,235}` at ranks 7 and 8. Execution
never reads the mutable research selector.

The preflight reconstructs all 16 exact Attic clauses and enumerates the full
20-coordinate combined universe (`2^20` assignments). This enumeration size is
not the target-clause coverage: width 238 leaves 18 free bits, so target
coverage is exactly `2^18 = 262,144`. The pinned projection is:

- current exact Attic after proven M240: 68,096 assignments;
- alternative M238 target clause: 262,144 assignments;
- overlap: 65,536 assignments;
- target marginal: 196,608 assignments;
- projected combined Attic: 264,704 assignments.

Ordered-ordinal and full-key fingerprints for the current set, target,
intersection, marginal, and union are recomputed and compared with pinned
values. A status-20 result must pass this same exact projection before an exact
gain can be claimed. A status-10 result must independently reproduce all eight
public ChaCha20 blocks before recovery can be claimed.

## Terminal-gate and durability contract

Before sealing and again immediately before any spawn, the runner verifies the
canonical O1C-0162 preflight and terminal result, every result-recorded artifact
hash, all 128 commands/receipts/ACKs, cumulative counters, per-attempt and peak
RSS bounds, selector generations, checkpoint, PID/launch identity, graceful
stop command/footer, empty stderr, and dead recorded PIDs. Liveness is read from
the process table; the preflight does not signal those processes.

For each paid O1C-0166 attempt, ordering is strict:

1. append and `fsync` the command before native stdin receives it;
2. append and `fsync` the raw receipt before parsing or validation;
3. ingest the receipt through the sealed O1C-0156 controller;
4. atomically publish and `fsync` the advancing selector generation;
5. append and `fsync` the corresponding ACK;
6. only then construct an identical retry authorized by prior status 0.

LIVE, COMMANDS, ACKS, and stderr are append-only. The unique O1C-0166 prefix,
exclusive output reservation, and running lock prevent duplicate launches.
Checkpoint replacement is atomic and the final result is exclusively created
only after a validated graceful terminal footer.

## Zero-science verification

The toy and tests are protocol-only and never open the scientific CNF:

```sh
make check
make test
make validate-only
```

While O1C-0162 is running or lacks its sole authorizing terminal,
`make validate-only` returns the explicit conditional waiting state and creates
no launch envelope. After the audited gate exists,
`python3 o1c0166_preflight.py --write-preflight` may exclusively create the
immutable `GO` envelope; it still launches nothing. `execute_o1c0166.py` is the
only scientific entry point and is never invoked by check, test, or validation.
