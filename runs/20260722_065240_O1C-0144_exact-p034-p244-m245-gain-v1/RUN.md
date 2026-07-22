# O1C Run O1C-0144

- Schema: `o1c-run-capsule-v1`
- Status: `completed`
- Claim level: `VALIDATION`
- Git commit: `96663d337c2319851415121174cdf45de8f4d43d`
- Started (Europe/Berlin): `2026-07-22T06:52:40.247900+02:00`
- Ended (Europe/Berlin): `2026-07-22T06:52:40.291748+02:00`
- Elapsed seconds: `0.043848`
- Command: `/Library/Frameworks/Python.framework/Versions/3.13/bin/python3 scratch/o1c0144_exact_gain/verify_and_capsule.py --write-capsule`

## Hypothesis

The selected P34 x P244 fourth exact M247 corner closes a confluent M245 clause and grows the exact union by 512 complete keys.

## Prediction

Both pivot orders yield 419c83f7..., with exact enumeration old=4096, overlap=1536, marginal=512, combined=4608.

## Controls

- zero solver calls and zero process signals during verification and finalization
- byte-bind the immutable two-line q0 transcript and result
- enumerate every assignment in the exact 14-coordinate union
- claim zero recovered bits and zero recovered keys

## Budgets

```json
{
  "maximum_additional_solver_calls": 0,
  "maximum_enumerated_assignments": 16384,
  "maximum_process_signals": 0,
  "maximum_target_or_reveal_reads": 0
}
```

## Pinned source hashes

- `executor`: `93d987887a6cca85a9a59ff88b3f68c8811c906139bc7497fcdd4e8f259e1e02`
- `o1c0131_receipt`: `db658fa68f3391ef602d788467e7af3153fe3bf38f0dd6713bd300842cecda3d`
- `o1c0136_receipt`: `8f3188bfe30fad5430f24e8792c50be716501ea7032822e3585bb963cedf6373`
- `o1c0142_receipt`: `406fb8c6a755987c9e03a1ff2e9caa00899849bda1649b044d7d8860b381bcd3`
- `o1c0143_preflight`: `079651ca5c0917370af9f3a477070da554991dec6faa1de6b209269aee9f5ed0`
- `q0_result`: `f2fe1b3edbffb899a9fc70bdbb049782508839dab79170437363ccfbd64d8708`
- `q0_transcript`: `a4f7d47dc677d31f0966199b1c87815fc601601d59cedcaf8f4c30341b937729`
- `result`: `f9bec3dd495eabd393eff0888d209a9629487d0cc4ccde8db1a743d7d8216599`
- `verifier`: `45e4cc357d2715f98183fc78f932d53ffc0ebb49492b8471f7ea58b6190e58a0`

## Metrics

```json
{
  "additional_solver_calls": 0,
  "combined_exact_union_keys": 4608,
  "enumerated_assignments": 16384,
  "final_width": 245,
  "marginal_new_keys": 512,
  "new_subcube_keys": 2048,
  "old_exact_union_keys": 4096,
  "overlap_keys": 1536,
  "process_signals": 0,
  "q0_peak_rss_bytes": 319963136,
  "q0_wall_microseconds": 45971402,
  "recovered_bits": 0,
  "recovered_keys": 0
}
```

## Next highest-ROI action

Ingest the new exact M245 clause and measured +512 semantic reward into the continual bounded router; do not reinterpret pruning as recovery.
