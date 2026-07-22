# O1C Run O1C-0146

- Schema: `o1c-run-capsule-v1`
- Status: `completed`
- Claim level: `VALIDATION`
- Git commit: `9bc05092e996dbf509ffc6b319a36eb4fc46629f`
- Started (Europe/Berlin): `2026-07-22T07:03:47.912926+02:00`
- Ended (Europe/Berlin): `2026-07-22T07:03:47.945694+02:00`
- Elapsed seconds: `0.032768`
- Command: `/Library/Frameworks/Python.framework/Versions/3.13/bin/python3 scratch/o1c0146_exact_gain/verify_and_capsule.py --write-capsule`

## Hypothesis

The eighth exact M247 corner closes a confluent M244 cube and adds 512 exact complete keys.

## Prediction

All six pivot orders yield e2470369..., with exact union 4608/3584/+512/5120.

## Controls

- zero solver calls and zero process signals during verification and finalization
- verify all eight corners and all six pivot orders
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

- `base_verifier`: `45e4cc357d2715f98183fc78f932d53ffc0ebb49492b8471f7ea58b6190e58a0`
- `executor`: `2cb5a5a0908124903ce244ccde96bdeb534863c5b9528a80173fa9bbbc4a9b92`
- `o1c0145_preflight`: `9d15da6abab41bb3d8e872f6a38454de4183d39010e395f1dfb45cd9954832d9`
- `q0_result`: `bdbcf6348a643eaaf871e7aa86ce54dbacfe090f1ae8d831aac26fd1a44243b3`
- `q0_transcript`: `972ca839a0ad921689bf8248ed32536dcc1d1cc5352c90ae4c5ec570664034e0`
- `result`: `dec706e862f0e79ba09ad3070b708840a01ebf4c6ada5f0af426a80392e58b72`
- `verifier`: `9b7e44722b49413db17765b75f4dab9ba91d931fe0008c9b900041fba7532e99`

## Metrics

```json
{
  "additional_solver_calls": 0,
  "combined_exact_union_keys": 5120,
  "enumerated_assignments": 16384,
  "final_width": 244,
  "marginal_new_keys": 512,
  "new_subcube_keys": 4096,
  "old_exact_union_keys": 4608,
  "overlap_keys": 3584,
  "pivot_orders_verified": 6,
  "process_signals": 0,
  "q0_peak_rss_bytes": 351043584,
  "q0_wall_microseconds": 43961938,
  "recovered_bits": 0,
  "recovered_keys": 0
}
```

## Next highest-ROI action

Ingest the exact M244 cube and +512 reward into the continual router; pruning is not recovery.
