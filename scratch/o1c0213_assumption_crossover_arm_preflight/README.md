# O1C-0213 assumption-crossover parallel arm

O1C-0213 is an isolated, zero-science preflight package for one cold M238
resident experiment. It combines the exact O1C-0167 scientific identity with
the O1C-0210 native actuator and changes exactly one mechanism at sequence 192:
the order in which the unchanged M238 assumptions reach `solver.assume()`.

This directory is preparation only. Its immutable preflight decision is
`READY_FOR_PARALLEL_COLD_ARM_BUT_NO_LAUNCH_RESOURCE_GATE`. Creating the package
and writing its capsule execute no solver query and create no GO envelope,
runtime directory, PID record, command, receipt, ACK, checkpoint, or result.
The focused test suite starts the real native once and immediately sends a
zero-query stop solely to verify its actual footer wire contract.

The historical v1 capsule remains immutable. Its executor expected retired
footer field names and therefore was never launch-safe; the attempted outer
launch on 2026-07-23 created no PID, runtime, or science call. The parallel v2
capsule supersedes that launch contract without changing the scientific
identity, actuator, query sequence, or frozen orders.

## Frozen scientific identity

- candidate:
  `3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592`;
- exact M240 parent mask:
  `00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f`;
- exact parent-clause SHA-256:
  `609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558`;
- attempted drop: variables `{200,18}`;
- M238 query:
  `00fcfdfffdffffffffffffffffdfffffffffffffffffffff7ffffffffeffd77f`;
- conflict limit `4096`, query limit `512`, seed `0`;
- one future cold native PID and one future CaDiCaL instance;
- no scientific wall timeout and no target or reveal input.

The native source, binary, and actuator capsule come from commit
`51c04b218ee7cb35e57c664b80c9ae2382664e5b`. Their sealed SHA-256 values are:

- source: `79fcd00c9aa224351058f717c7759055f607050d8d4b2ecd9180b5f199f747b4`;
- binary: `bff5800ab738e6d5c35c15c7d65fae9145e6c518e00d397581c721577269834f`;
- actuator capsule:
  `686f3f98acac88fa96dadb4dc9b87c9589fe2b512ace60ad763234b4cd54d785`.

The arm-private frozen orders preserve the exact bytes of their public tracked
origins:

- natural feed:
  `f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e`;
- O1 selector:
  `878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751`;
- O1 capture:
  `f77d855ed0093276ca2264035527ad1b0beeebf729ad61defa0143071fd00045`.

Both orders are unique permutations of `1..256` and differ at exactly 255 of
256 positions. They are separate files and separate inodes from their origins.

## Wire contract

The native must advertise the O1C-0210 crossover schemas and
`assumption_feed_mode=selector-crossover` with cutoff exactly `192`.

- receipts `r0..r191` must state `assumption_order_source=natural-feed`, the
  frozen natural-order hash, and `assumption_count=query_width`;
- receipts `r192+` must state `assumption_order_source=selector`, the frozen O1
  hash, and the same count equality.

`assumption_crossover_controller.py` retains the O1C-0156
receipt→ACK→command state machine and adds fail-closed validation of those
actuator fields. Wrong schemas, cutoff, order source, order hash, count, limits,
candidate, parent, or query identity are rejected.

## Isolation and parallel launch gate

Every mutable future artifact is mapped below this directory's absent
`runtime/` path. The preflight rejects duplicate paths, symlink ancestry,
pre-existing outputs, and any alias into the O1C-0166 or O1C-0167 live-arm
directories. It also rehashes the CNF, native source/binary/capsule, base
controller, origins, copies, and its own implementation.

`execute_o1c0213.py` cannot reserve an output or spawn a process until it has:

1. reconstructed the immutable preflight capsule byte-for-byte;
2. received a canonical mode-`0444` resource gate with a matching capsule,
   payload, argv, and binary identity;
3. verified that the gate is at most five minutes wide, currently live, names
   no conflicting science PID, explicitly names protected O1C-0167 as
   read-only/untouched, reports O1C-0213's own paths clear, and contains at
   least one logical CPU plus 1 GiB available memory;
4. revalidated all arm-private output paths.

The executor then lowers itself to nice `10`; the single-threaded CPU CaDiCaL
child inherits that priority and receives one-thread library limits with
accelerator discovery disabled. Before launch and every eight queries it reads
macOS memory pressure and waits in five-second intervals while free headroom is
below 20%. It never signals, pauses, restarts, or writes into O1C-0167.

No resource-gate file is supplied here. That omission is intentional and is
the final launch interlock, not an incomplete implementation. A fresh explicit
parallel-launch decision must create it separately after a read-only
CPU/RAM/PID/path snapshot.

## Zero-science checks

```sh
make check
make test
make preflight
make capsule
```

`make capsule` runs the focused checks first, then exclusively creates one
canonical timestamped mode-`0444` preflight capsule. A second capsule write is
rejected. The checks consume zero solver queries; only the zero-query footer
smoke starts the native process.
