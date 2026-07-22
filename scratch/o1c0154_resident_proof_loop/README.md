# O1C-0154 resident proof loop

This is the first exact path that does not throw away the native proof state at
each observation boundary.  O1C-0155 starts one injected Full-Round CaDiCaL
process and keeps that PID alive across q0, q1, q2, and every later deletion.

For every native row the controller performs this transaction:

1. append the complete JSON row to the registered LIVE stream and `fsync` it;
2. wait without a wall timeout until the living O1 selector checkpoint proves
   that exact byte offset was consumed;
3. copy the selector's coherent order/metadata pair into the native process's
   private hot pair;
4. write exactly one `c` byte to the existing process.

`status=0` therefore becomes navigation rather than termination.  A strict
status-20 core or SAT model pauses at the safe boundary while retaining the
native PID; the operator may send `continue` or `stop` on the controller's
stdin.  SIGINT/SIGTERM and the stop file are also honored only at a boundary.

Preflight and launch:

```sh
python3 scratch/o1c0154_resident_proof_loop/test_resident_proof_loop.py
python3 scratch/o1c0154_resident_proof_loop/resident_proof_loop_preflight.py --validate-only
python3 -u scratch/o1c0154_resident_proof_loop/run_o1c0155_resident_loop.py
```

The scientific controller has no wall timeout.  It refuses to overwrite a
prior O1C-0155 lineage and never reads a target key or historical reveal.
