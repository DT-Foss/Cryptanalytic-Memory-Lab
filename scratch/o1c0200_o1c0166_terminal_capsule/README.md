# O1C-0200 — O1C-0166 natural terminal capsule

This package freezes the complete O1C-0166 terminal event as a deterministic,
self-contained ten-file evidence bundle plus capsule. The preserved outcome is
the natural r511/attempt-512 `status=0` stop
`COLD_SUCCESSOR_512_ATTEMPTS_STATUS0`; it is an UNKNOWN-at-budget endpoint,
not an exact-core or key-recovery result.

## Claim boundary

The seal performs no scientific or solver call, consumes no target or reveal,
and does not inspect, signal, stop, or resume the historical resident process.
The PID manifest is evidence only. A read-only `git` helper validates committed
provenance; no PID, liveness, or process-table query is made.

The status-0 result authorizes only the already prepared O1C-0167 third-pair
route, conditionally and subject to O1C-0167's own preflight. It does not
reinterpret any status-0 receipt as proof and makes no new core, key, recovery,
cross-query-transfer, causal, or endpoint-predictive claim.

The branch validator also enforces the unrealized alternatives:

- `status=10` requires an M238-compatible model and a matching independent
  public eight-block ChaCha20 `PASS`;
- `status=20` after the committed r479 boundary requires an exact M238-or-
  stronger subset core, exact launch-time projection arithmetic, and either
  the pinned O1C-0172 current-Attic M238 rebase or an explicitly deferred safe
  rebase for a stronger core;
- direct or pre-r480 terminal variants are rejected because they contradict
  the committed O1C-0199 prefix.

## Provenance and terminal facts

O1C-0199 is pinned at commit
`f4191f56b7c837bf6b34bae151ccfbbaaaba994f`, root tree
`14c500b392c18ffb2e111d9b4dd83389f6c052ea`, scratch tree
`82ca9301e058cbf7fe15bb149c93888612d21a16`, and package tree
`a4cc58de8dbae56dd0fc4961ebe6db6b0f9c0807`. Its exact capsule and generator
Git blobs, byte hashes, package inventory, r479 LIVE/ACK prefixes, receipt 479,
ACK 479, and 480-attempt checkpoint projection are all revalidated.

The terminal aggregate is 512 UNKNOWN receipts, 2,097,476 conflicts,
3,181,258 decisions, 221,505,270,521 propagations, 45,899,900,906 native query
microseconds, 45,905,992,947 total wall microseconds, and a 709,820,416-byte
controller-observed peak RSS. The four complete post-r479 score windows end at
r487, r495, r503, and r511; none exceeds the retained r463 K maximum
`2.5278320875425995`.

## Sealed artifacts

Every row is mode `0444`. The generator itself is 77,548 bytes with SHA-256
`3bd55a228b86b0b00726be2ae7f0e8e42184747f4c34db96e917e8bf020eb901`.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_PREFLIGHT.json` | 20,016 | `5e978393ece0017007f0275287530b605972b768cdb5a08a96c4cc29a8a32018` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_LIVE.jsonl` | 804,164 | `835f76d5d1b543d295f7ef57d27be920ea5ffcda0445d0a9d0cb532ae6accb7f` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_COMMANDS.jsonl` | 372,312 | `a66a3d919967514cc4e83e62c95669eb075d30b8dc6982ccc01c8ec20fea5f25` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_ACKS.jsonl` | 328,484 | `c3fb4be7e843a662e47fb5271cd624d52375a68217315136327bea604b87b9ca` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_CHECKPOINT.json` | 926,730 | `d2c57020fc9c5f769555937725cce4d7112839db1051d395514af0055f483f41` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_PID.json` | 1,173 | `2b5c446a543c066a335f7c51f7b9c4889d28b9a7999ce4dc2e0ed3348a73dffa` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_PRIVATE_SELECTOR_ORDER.txt` | 916 | `878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_PRIVATE_SELECTOR_METADATA.json` | 150 | `ed976e038f9c71b57677753c7702f506f0dec8ae94465b061a076715d6626838` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_STDERR.log` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `frozen/O1C0166_RESIDENT_M238_EXTENDED_20260722_RESULT.json` | 930,929 | `f53ad3eb28d8bf1bd4d0b62a108c1fb5ef7cb73375b4bfd7734c80bb399852b8` |
| `O1C0200_O1C0166_TERMINAL_CAPSULE_20260723.json` | 21,474 | `dc52c1d9db73b0f5ead750c2baad6f7d6b9b5b8cba82e4891d11116498d96c81` |

## Verification

The one-time writer uses hard-link publication with collision preflight,
atomic no-replace semantics, rollback on partial failure, parent-directory
symlink rejection, and mode `0444` before publication. A second write fails
without changing any output.

Git checks out non-executable files as `0644`. `materialize_sealed.py` first
opens all eleven regular files without following symlinks, validates every
pinned size and SHA-256, then seals retained descriptors to `0444` and
revalidates path identity and bytes. Verification thereafter reads only the
frozen bundle, the local generator, and pinned Git objects—not the live
O1C-0166 source directory.

Run the complete gate:

```sh
make all
```

It runs `py_compile`, Ruff format/lint checks, Pyright, the branch-aware pytest
suite, fresh-checkout mode materialization, deterministic capsule verification,
and a byte-for-byte regeneration diff. Individual targets are `make check`,
`make test`, `make verify`, `make diff`, and `make status`; `make write` is
only the already-completed one-time publication step.
