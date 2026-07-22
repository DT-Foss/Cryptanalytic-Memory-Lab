# O1C Run O1C-0148

- Schema: `o1c-run-capsule-v1`
- Status: `completed`
- Claim level: `VALIDATION`
- Git commit: `9520a2e890bb9248a2d00b46de060637c4d5e97c`
- Started (Europe/Berlin): `2026-07-22T07:20:39.012108+02:00`
- Ended (Europe/Berlin): `2026-07-22T07:20:39.019435+02:00`
- Elapsed seconds: `0.007327`
- Command: `'/Users/bhkmie/Documents/Krypto karm/Kryptkram codex/o1-cryptanalytic-memory-lab/.venv/bin/python' scratch/o1c0148_recursive_m244_finalization/finalize_o1c0148.py --write-capsule`

## Hypothesis

A proven exact M244 clause reused in the persistent core can produce an exact same-or-stricter core within the frozen one-query horizon.

## Prediction

The predeclared q0 outcome table is binding: status0 is telemetry only and pivots to clause injection or persistent proof reuse.

## Controls

- zero additional scientific solver calls and zero q0 replay
- verify the sealed transcript as exactly header plus q0
- recompute the 244-bit clause identity independently
- status0 cannot support UNSAT, SAT, exact-gain, key, or bit claims
- zero target or reveal reads during scientific execution and finalization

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

- `cnf`: `7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd`
- `environment_resource_receipt`: `a5b208f35fdde3b8ea146273245de8084a0e062dd975c9093b04f730839acfce`
- `executor`: `2819220836c55c0ef3a82dc6f4313f3ecdc036a362b721ef81cfea586254cf83`
- `finalizer`: `695937dfb329e899715196c832fa0a38315ec8b4eb05e65f616835cf8e496a88`
- `native`: `a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade`
- `native_source`: `c78471c0f7d7871dbea397d4386cd389a21136317706f2d8136be199af19cb2c`
- `preflight`: `18be532d96203f9939507503a2a67ebd72117233df373aca11ce5dffdecbcb0e`
- `result`: `3209caae59f78a385793e5bcef4de3ed3700d28de6ba8533b79e544040ea7932`
- `semantic_assertions`: `9a5f8cb8df7b01f2f432d48363699628af8c520d10a7f9187326f6ce943bc33f`
- `stderr`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `transcript`: `b7a32800a991b092e47e626243c9ce9c7acfb69aa9b3dc449d4dcfab4a437c41`

## Metrics

```json
{
  "additional_solver_calls": 0,
  "new_exact_gain": 0,
  "process_signals": 0,
  "q0_conflicts": 4099,
  "q0_decisions": 12470,
  "q0_peak_rss_bytes": 411779072,
  "q0_propagations": 311137379,
  "q0_status": 0,
  "q0_wall_microseconds": 115967392,
  "query_one_started": false,
  "query_width": 244,
  "recovered_bits": 0,
  "recovered_keys": 0,
  "scientific_query_replays": 0,
  "target_or_reveal_reads": 0,
  "wall_seconds_including_native_load": 116.38415833300678
}
```

## Next highest-ROI action

Reuse or inject the already-proven M244 clause persistently; do not repeat this exact q0 tuple or promote status0 as exact gain.
