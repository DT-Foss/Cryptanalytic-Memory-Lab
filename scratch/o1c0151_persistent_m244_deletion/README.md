# O1C-0151 persistent M244 deletion successor

O1C-0150 proved that injecting the already exact M244 clause into the same
CaDiCaL instance reactivates M244 with status 20, zero conflicts, zero
decisions, 19,651 propagations, and 14,360 microseconds. O1C-0151 consumes
that measured reward as bounded-state update 11 while the serialized state
remains exactly 10,296 bytes and the external exact attic remains 5,120 keys.

The selected O1C-0152 successor reuses the sealed O1C-0149 native binary. It
does not add C++ code. After q0 reactivates M244, the executor writes exactly
one `c` boundary byte and permits only the first native `chunk_deletion` q1 to
finish. The frozen generation-887 learned order drops its first 128 active
variables, producing the exact width-116 query mask:

```text
drop  00fb7ff9bdffffc36d259108d200a400bc80074080010c00b0dc4ffffffff72f
query 000480064000003c92da6ef72ddf5bff437ff8bf7ffef3ff4f23b00000000050
```

The executor then stops at q1's safe boundary. Any status-20 core is a subset
of the width-116 q1 query and therefore necessarily a strict shrink from the
active M244. Its exact marginal coverage is computed by closed-form subcube
cardinality minus complete overlap against the sealed 5,120-key attic. Status
0 preserves all solver telemetry.
Status 10 must pass independent public eight-block ChaCha20 recomputation.
There is no scientific wall timeout.

Validate without touching the scientific CNF:

```sh
ruff check scratch/o1c0151_persistent_m244_deletion/*.py
pyright scratch/o1c0151_persistent_m244_deletion/*.py
PYTHONPYCACHEPREFIX=/tmp/o1c0151-pycache \
  python3 scratch/o1c0151_persistent_m244_deletion/test_persistent_m244_deletion.py
```

The test makes one tiny zero-clause toy call through q0 and q1. It makes no
scientific solver call. `execute_o1c0152_q1.py` is prepared but is not run by
O1C-0151.
