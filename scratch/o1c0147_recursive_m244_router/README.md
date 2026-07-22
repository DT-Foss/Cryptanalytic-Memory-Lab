# O1C-0147 recursive M244 router

This sealed, no-solver continuation promotes the exact O1C-0146 cube result,
advances the fixed O1 state from update 8 to 9, and reconstructs the exact
5,120-key clause union. It deliberately stops filling the contrast lattice.

The selected O1C-0148 query feeds the proven M244 falsifying assumption back
into the same Full256 formula. A strict status-20 subset is a deeper direct
exact core; the same M244 is an exact confirmation and hands off to persistent
deletion; status 0 becomes routing telemetry; status 10 requires public
verification because it contradicts the sealed clause unless there is an
implementation bug.

The preflight uses native query-limit 512 plus the safe boundary-control FD,
but performs no solver, CNF, target, reveal, page, or process operation.

```sh
ruff check scratch/o1c0147_recursive_m244_router/*.py
pyright scratch/o1c0147_recursive_m244_router/*.py
PYTHONPYCACHEPREFIX=/tmp/o1c0147-pycache \
  python3 scratch/o1c0147_recursive_m244_router/test_recursive_m244_router.py
PYTHONPYCACHEPREFIX=/tmp/o1c0147-pycache \
  python3 scratch/o1c0147_recursive_m244_router/recursive_m244_router.py \
  --validate-only
```
