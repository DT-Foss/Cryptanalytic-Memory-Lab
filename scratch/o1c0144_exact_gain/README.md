# O1C-0144 exact P34 x P244 gain

`verify_and_capsule.py` consumes only sealed predecessor receipts, the sealed
O1C-0143 router preflight, and O1C-0144's immutable query-zero evidence. It
reconstructs all four M247 corners, resolves both pivot orders, and completely
enumerates the 16,384 assignments in the exact coordinate union.

Required outcome: final M245, old union 4,096, overlap 1,536, marginal gain
512, combined union 4,608, and zero recovered bits or keys. Verification and
capsule finalization make no solver call and send no process signal.

```sh
python3 scratch/o1c0144_exact_gain/verify_and_capsule.py --verify-only
python3 scratch/o1c0144_exact_gain/verify_and_capsule.py --write-result
python3 scratch/o1c0144_exact_gain/verify_and_capsule.py --verify-result
python3 scratch/o1c0144_exact_gain/verify_and_capsule.py --write-capsule
```
