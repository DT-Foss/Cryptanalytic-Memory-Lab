# O1C-0168 matched M240 memory-off control

O1C-0168 prepares a single fresh-process replay of the archived `O1C-0161` M240
attempt-0 identity. The sealed native binary retains its required capacity of
`512`, while the executor is hard-capped at one scientific query. It
reconstructs the private selector metadata at generation `1698`, uses the frozen selector order
SHA-256 `878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751`,
keeps seed `0`, keeps the `4096` conflict limit, and injects the same proven
parent M242 clause that `O1C-0161` used.

The scientific target is the archived `O1C-0161` `r0` receipt, not a looser
performance profile. `O1C0168` compares the fresh receipt to that archive on
every scientific receipt field. Only `native_pid` and `wall_microseconds` may
vary. A match is the sole condition under which the result capsule is allowed to
bridge to the archived resident `r106 -> status20` endpoint and state the
equal-total-budget geometry of `107` fresh cold starts versus `107` resident
queries for this exact M240 identity. No claim is allowed to generalize beyond
that identity. Before the native process starts, the preflight snapshots and
audits all archived receipts `r0..r106`: one PID, contiguous receipt/retry
chains, identical M240 masks and selector order, 106 status-0 receipts, the
terminal status-20 core, cumulative counters, and footer totals. Runtime
comparison uses only that in-memory sealed snapshot and never reopens the
archived live log after process start.

The control is prepared only. `make validate-only`, `make test`, and
`python3 o1c0168_preflight.py --write-preflight` never start the scientific
native binary. `execute_o1c0168.py` is the only scientific entry point.

```sh
make check
make test
make validate-only
```

Most tests use `toy_o1c0168_memory_off.py`, which speaks the O1C-0156 wire
protocol but never opens the Full-Round CNF. A zero-query native smoke opens the
sealed binary only through its header, confirms native capacity `512`, closes
stdin, checks the zero-query EOF footer, and reaps that process. The suite covers:

- exact `r0` scientific-field matching;
- fail-closed mismatch classification;
- durable malformed paid-receipt preservation;
- no-overwrite refusal for owned output paths;
- exactly one executor query followed by durable STOP;
- the real sealed native header without dispatching a query.
