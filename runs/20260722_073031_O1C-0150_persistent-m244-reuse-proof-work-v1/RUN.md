# O1C Run O1C-0150

- Schema: `o1c-run-capsule-v1`
- Status: `completed`
- Claim level: `VALIDATION`
- Git commit: `0e9f017214ebf0af22e1d700c605a185742265e0`
- Started (Europe/Berlin): `2026-07-22T07:30:31.654021+02:00`
- Ended (Europe/Berlin): `2026-07-22T07:30:31.659833+02:00`
- Elapsed seconds: `0.005812`
- Command: `'/Users/bhkmie/Documents/Krypto karm/Kryptkram codex/o1-cryptanalytic-memory-lab/.venv/bin/python' scratch/o1c0150_persistent_reuse_finalization/finalize_o1c0150.py --write-capsule`

## Hypothesis

Injecting the already-proven M244 clause into the persistent solver collapses the work needed to recover the same exact status20 core.

## Prediction

A same-M244 status20 result has zero new union gain but directly measures proof-work reduction against sealed O1C-0148.

## Controls

- zero additional scientific solver calls and zero q0 replay
- seal extension source, inherited source, binary, CNF, and executor
- recompute M244 width and clause SHA-256 independently
- recompute all proof-work, end-to-end wall, and RSS reductions
- claim zero new exact gain, recovered bits, and recovered keys

## Budgets

```json
{
  "expected_capsule_manifest_entries": 17,
  "maximum_additional_solver_calls": 0,
  "maximum_process_signals": 0,
  "maximum_scientific_query_replays": 0,
  "maximum_target_or_reveal_reads": 0
}
```

## Pinned source hashes

- `base_source`: `c78471c0f7d7871dbea397d4386cd389a21136317706f2d8136be199af19cb2c`
- `binary`: `47ad805471f8d6fe5d69675094fb1278ee19a50096ef9978bbf20a3d6108b97c`
- `cnf`: `7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd`
- `executor`: `36081a24c72742c0bd011f353eb738bec7ada5a6e35aa77bb3cb3ff23dc52775`
- `finalizer`: `8ed359aade6d09710671e58e920007cb94f076448b8d6feb6126252449e081b7`
- `independent_comparison`: `75ea8894a64ef98b284038e56cd12159faaf9ed9c863a3b23f4c7704a1f29edc`
- `o1c0148_result`: `3209caae59f78a385793e5bcef4de3ed3700d28de6ba8533b79e544040ea7932`
- `preflight`: `33eec814624b0123320ab36deea5ea5656137e634c11523919b2f427cf157134`
- `result`: `73529437e2a77ae9a1f15638e8e6589f923dece2e5ca3295463d6b24590892c6`
- `source`: `aa914033411420a2433ab8ed41936bfa74809e58bc566a2c20dbeb0575ea933b`
- `stderr`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `transcript`: `f09d49df88380d0a8dc02fdf5793ce9cfbd9316b9e963d208f42ec3923b40cd5`

## Metrics

```json
{
  "additional_solver_calls": 0,
  "baseline_q0_conflicts": 4099,
  "baseline_q0_decisions": 12470,
  "baseline_q0_peak_rss_bytes": 411779072,
  "baseline_q0_propagations": 311137379,
  "baseline_q0_wall_microseconds": 115967392,
  "baseline_wall_seconds_including_load": 116.38415833300678,
  "new_exact_domain_gain": 0,
  "q0_conflicts": 0,
  "q0_decisions": 0,
  "q0_peak_rss_bytes": 204210176,
  "q0_propagations": 19651,
  "q0_status": 20,
  "q0_wall_microseconds": 14360,
  "query_width": 244,
  "recovered_bits": 0,
  "recovered_keys": 0,
  "same_exact_m244": true,
  "scientific_query_replays": 0,
  "wall_seconds_including_load": 0.4476515410351567
}
```

## Next highest-ROI action

Continue persistent deletion from the confirmed M244 while retaining the injected proof clause; do not count same-M244 reuse as new gain.
