# O1C-0142 exact gain finalizer

`verify_exact_gain.py` independently reconstructs the P110 x P244 four-corner
square from the sealed O1C-0131 and O1C-0136 receipts, the sealed O1C-0140
router preflight, and O1C-0142's immutable two-line query-zero transcript.

It resolves both pivot orders, exhaustively enumerates all 16,384 assignments
in the exact coordinate union, and requires:

- final width: 245;
- old exact union: 3,584 complete keys;
- overlap: 1,536 complete keys;
- marginal gain: 512 complete keys;
- combined exact union: 4,096 complete keys;
- recovered bits and keys: zero.

The finalizer performs no solver call and sends no process signal.  The
rejected `--query-limit 1` adapter launch is retained as pre-solver provenance.

```sh
python3 scratch/o1c0142_exact_q0_boundary/verify_exact_gain.py --verify-only
python3 scratch/o1c0142_exact_q0_boundary/verify_exact_gain.py --write-result
python3 scratch/o1c0142_exact_q0_boundary/verify_exact_gain.py --verify-result
python3 scratch/o1c0142_exact_q0_boundary/verify_exact_gain.py --write-capsule
```
