# O1C-0149 persistent exact-M244 reuse

The existing O1C-0132 binary has no external clause-injection option. This
package therefore adds the smallest native extension: it includes the sealed
O1C-0132 source, overrides only `read_dimacs`, and calls CaDiCaL `add(lit)` / 
`add(0)` after the original CNF is loaded and before root propagation. The
original persistent solver, assumption order, scheduler, conflict limit,
query rendering, and boundary handshake remain the execution path.

The exact O1C-0148 status-0 receipt is ingested into the bounded O1 state as a
zero-gain telemetry event. State update 10 remains exactly 10,296 bytes. That
state conditions the decision to stop repeating the same unassisted M244
query: O1C-0150 injects the already proven M244 clause and makes exactly one
boundary-controlled query. The result directly compares conflicts, decisions,
propagations, and wall time against O1C-0148 while preserving strict-subset
exact-gain upside.

Build and validate without touching the scientific CNF:

```sh
make -C scratch/o1c0149_persistent_m244_reuse
ruff check scratch/o1c0149_persistent_m244_reuse/*.py
pyright scratch/o1c0149_persistent_m244_reuse/*.py
PYTHONPYCACHEPREFIX=/tmp/o1c0149-pycache \
  python3 scratch/o1c0149_persistent_m244_reuse/test_persistent_m244_reuse.py
```

The test makes one tiny zero-clause toy-solver call to prove that the injected
unit clause returns the exact failed-assumption core. It makes no scientific
solver call. `execute_o1c0150_q0.py` is prepared but is not run by O1C-0149.
