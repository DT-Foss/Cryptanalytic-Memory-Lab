# O1C-0167 third-pair M238 cold successor

O1C-0167 is a fail-closed cold successor to O1C-0166. It can be sealed only
after O1C-0166 has naturally stopped as
`COLD_SUCCESSOR_512_ATTEMPTS_STATUS0`: exactly 512 status-0 receipts, one
durable ACK per receipt, a matching natural footer, complete immutable artifact
hashes, no running lock, and dead recorded controller and native PIDs. Status
10, status 20, an operational failure, the wrong count or status, a missing or
altered artifact, a malformed footer, a live/ambiguous PID, or any remaining
run lock refuses this path.

O1C-0166 is only a terminal authorization gate. O1C-0167 starts one fresh
native PID and one fresh CaDiCaL instance. It retains no O1C-0166 learned
clause, heuristic, proof state, or other in-memory state, and status 0 is never
promoted to a clause. The sole scientific parent is O1C-0161's proven exact
M240 clause. The fresh process receives at most 512 identical M238 queries,
with conflict limit 4096, seed 0, the natural feed order, the frozen selector,
and no external scientific wall timeout.

Process freshness means a newly spawned subprocess initialized only from that
cold M240 parent; it is not inferred from PID arithmetic. For compatibility,
the manifest also promises a numerically distinct PID, so the executor compares
the new PID with both audited O1C-0166 PIDs and fails closed on OS PID reuse.

The sealed identities are:

- proven M240 mask: `00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f`;
- proven M240 clause SHA-256: `609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558`;
- third-pair drop variables: `{200,18}`;
- drop mask: `0000020000000000000000000000000000000000000000008000000000000000`;
- target M238 mask: `00fcfdfffdffffffffffffffffdfffffffffffffffffffff7ffffffffeffd77f`;
- target clause SHA-256: `b1d24bbe7674a4ffb44af016903d64b117c90be53caec99e7b44804da321be8a`.

## Frozen selection and exact projection

The immutable selector begins
`9,10,225,251,246,252,25,235,200,18`. Coordinates `9,10,225,246` are
already free in the proven M240 clause. O1C-0162 exhausted `{251,252}` at
ranks 4/6, and O1C-0166 exhausted `{25,235}` at ranks 7/8. The next disjoint
active pair is `{200,18}` at ranks 9/10. Execution never reads the mutable
research selector.

The preflight pins the proven O1C-0171 capsule at
`60baa5ef6769ba6e6ac07da0dca191cb5a677d6b68e7e34c0135807769cc078f`,
its generator at
`621ea61f9b200d82aa439df23a4548dbe333906b169cc1f01c428313ee9b5c03`,
and both committed blobs at source commit `2628e53`. It reconstructs all 24
current exact Attic clauses, completely enumerates each clause's falsifying
complete-key subcube, and hard-gates the resulting literal set:

- current exact Attic: 85,504 complete keys;
- current full-key-set SHA-256:
  `b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b`;
- third-pair M238 target clause: 262,144 assignments;
- overlap: 65,536 assignments;
- target marginal: 196,608 assignments;
- projected combined Attic: 282,112 assignments.

The 26-coordinate combined free-variable space is deliberately not swept as a
`2^26` ambient cube. The proof reconstructs the actual complete-key set of each
source clause and the target, then computes literal set intersection,
difference, and union. Counts and full-key fingerprints for the current set,
target, intersection, marginal, and union must all match. A status-20 result
must pass the same exact projection. A status-10 result may claim recovery only
after independent reproduction of all eight public ChaCha20 blocks.

## Gate, containment, and durability

Before sealing and again immediately before spawn, the runner reconstructs the
entire preflight and audits O1C-0166's canonical preflight, result, embedded
O1C-0162 authorization, all 512 commands/receipts/ACKs, cumulative telemetry,
selector generations, checkpoint, PID/launch identity, empty stderr, stop
command, natural footer, and every result-recorded artifact hash. Artifact
paths must resolve inside the repository and must be regular non-symlink files.
Process liveness is read through `/bin/ps`; the implementation never sends a
signal to O1C-0166.

Each paid O1C-0167 attempt obeys this durable order:

1. append and `fsync` the command before writing native stdin;
2. append and `fsync` the raw receipt before parsing it;
3. ingest the receipt with the sealed O1C-0156 controller;
4. atomically publish and `fsync` the next selector generation;
5. append and `fsync` the matching ACK;
6. only then authorize an identical retry after exact prior status 0.

LIVE, COMMANDS, ACKS, and stderr are append-only. The unique prefix, exclusive
output reservation, and run lock prevent duplicate launches. Checkpoints are
atomically replaced; the final result is exclusively created only after a
validated graceful footer.

## Zero-science verification

The toy and tests are protocol-only and never read the scientific CNF:

```sh
make check
make test
make validate-only
```

`make validate-only` returns
`WAITING_FOR_O1C0166_NATURAL_512_STATUS0_TERMINAL` while the run lock remains
or the sole authorizing terminal is absent. It creates no launch envelope and
starts no native process. Once the complete gate validates,
`python3 o1c0167_preflight.py --write-preflight` may exclusively create the
immutable GO envelope. Only `execute_o1c0167.py` can launch the scientific
process; check, test, and validation never invoke it.
