# O1C Run O1C-0142

- Schema: `o1c-run-capsule-v1`
- Status: `completed`
- Claim level: `VALIDATION`
- Git commit: `d4abec868e1f95c05a1ab9291f65234fe8c6026d`
- Started (Europe/Berlin): `2026-07-22T06:25:50.485540+02:00`
- Ended (Europe/Berlin): `2026-07-22T06:25:50.523949+02:00`
- Elapsed seconds: `0.038409`
- Command: `/Library/Frameworks/Python.framework/Versions/3.13/bin/python3 scratch/o1c0142_exact_q0_boundary/verify_exact_gain.py --write-capsule`

## Hypothesis

The router-selected P110 x P244 fourth exact M247 corner closes a confluent M245 clause and increases the sealed exact union by 512 keys.

## Prediction

Both pivot orders yield ef1938d5..., and exhaustive 2^14 enumeration reproduces old=3584, overlap=1536, marginal=512, combined=4096.

## Controls

- perform zero solver calls and zero process signals during verification and capsule finalization
- bind the immutable q0 result and exact two-line raw transcript byte-for-byte
- enumerate every assignment in the exact 14-coordinate union
- state explicitly that zero bits and zero keys were recovered
- retain the rejected pre-solver query-limit adapter correction as provenance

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

- `executor`: `b091bb26c2f45e0e7ccfb77976a03b2abdae551b960888c7efb5c0c5f1c56f0a`
- `o1c0131_receipt`: `db658fa68f3391ef602d788467e7af3153fe3bf38f0dd6713bd300842cecda3d`
- `o1c0136_receipt`: `8f3188bfe30fad5430f24e8792c50be716501ea7032822e3585bb963cedf6373`
- `o1c0140_preflight`: `1ec18adaad98b2ac2dd5d90dbbc60079c1f089a87dc73b68bdc0c221dc91510e`
- `q0_result`: `b84f075cd594a759a9564b08408aec1e0912268516e6aa12091948fe90c853f7`
- `q0_transcript`: `385c4669caf5fd0f7cd07ba6f2064bc94176a707b3b26c4f5c6ff835b62d6912`
- `rejected_adapter_stderr`: `944b0734cd4c1a26cd25823279508d6ecda366df1b41472eea669ed88a0b14c3`
- `result`: `406fb8c6a755987c9e03a1ff2e9caa00899849bda1649b044d7d8860b381bcd3`
- `verifier`: `b4bfe013cd3177abd688ce12a136d373a1f26d53bea983767c33d1c0b94c1141`

## Metrics

```json
{
  "additional_solver_calls": 0,
  "combined_exact_union_keys": 4096,
  "enumerated_assignments": 16384,
  "final_width": 245,
  "marginal_new_keys": 512,
  "new_subcube_keys": 2048,
  "old_exact_union_keys": 3584,
  "overlap_keys": 1536,
  "process_signals": 0,
  "q0_peak_rss_bytes": 346144768,
  "q0_wall_microseconds": 47549142,
  "recovered_bits": 0,
  "recovered_keys": 0
}
```

## Next highest-ROI action

Feed the new exact M245 clause and measured +512 gain into the bounded operator state; continue the 256-bit moonshot without treating pruning as recovery.
