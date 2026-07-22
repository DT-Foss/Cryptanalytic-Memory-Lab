# O1C Run O1C-0152

- Schema: `o1c-run-capsule-v1`
- Status: `completed`
- Claim level: `VALIDATION`
- Git commit: `f26324b8fb670447606ceb72cfb29eed2e4d265a`
- Started (Europe/Berlin): `2026-07-22T07:58:19.441545+02:00`
- Ended (Europe/Berlin): `2026-07-22T07:58:19.449366+02:00`
- Elapsed seconds: `0.007821`
- Command: `'/Users/bhkmie/Documents/Krypto karm/Kryptkram codex/o1-cryptanalytic-memory-lab/.venv/bin/python' scratch/o1c0152_m116_finalization/finalize_o1c0152.py --write-capsule`

## Hypothesis

After exact M244 reactivation, one same-process boundary continuation can test the frozen first 128-variable deletion as an M116 query.

## Prediction

q0 must reproduce exact M244; q1 status0 is telemetry only, while status20 alone could support a new exact subset.

## Controls

- zero additional solver calls and zero scientific replay
- verify exactly one process spawn and one boundary command
- derive the first 128 active drops from the sealed selector order
- recompute M244 and conditional M116 clause identities
- claim zero gain, recovered bits, and recovered keys for status0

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
- `executor`: `b0ab05e443a1ce254e4e1383c98ec9aa24e92ef007c05375763e01ab65bd3a37`
- `finalizer`: `bddaa869eb41f3b74cd3b704bb69e561d8f7bb6a6e101dfbd46f718a3f88b665`
- `independent_assertions`: `6821c667f3c828b714fa4f28481d2ea7e99d7c7e50741ea2800bfca7418d3442`
- `preflight`: `a677584446c99462bc69013041f9cab78a190fb2cc27e05031c7674981df260a`
- `result`: `81aa91016de9a4a5a47dee4296853348457d743e50a26f47657a1cff0604cfd7`
- `reused_binary`: `47ad805471f8d6fe5d69675094fb1278ee19a50096ef9978bbf20a3d6108b97c`
- `reused_source`: `aa914033411420a2433ab8ed41936bfa74809e58bc566a2c20dbeb0575ea933b`
- `selector_metadata`: `5214ed1b19b8f87f24888ed975371d1095731acfddb32c4154aa596400d5de40`
- `selector_order`: `4b00411e87340a8b227d7b8bab8ef2d3b0873d7c59820eca97f3fa15339b89b1`
- `stderr`: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- `transcript`: `d887471477daa34eb9c064f0b85c923715fa54b16a6f542d915dc2575e625398`

## Metrics

```json
{
  "additional_solver_calls": 0,
  "boundary_commands_written": 1,
  "new_exact_domain_gain": 0,
  "peak_rss_bytes": 412729344,
  "q0_conflicts": 0,
  "q0_decisions": 0,
  "q0_propagations": 19651,
  "q0_status": 20,
  "q0_wall_microseconds": 11414,
  "q0_width": 244,
  "q1_conflicts": 4096,
  "q1_decisions": 49560,
  "q1_drop_width": 128,
  "q1_propagations": 12219113,
  "q1_query_width": 116,
  "q1_status": 0,
  "q1_wall_microseconds": 4496016,
  "recovered_bits": 0,
  "recovered_keys": 0,
  "same_solver_instance_q0_to_q1": true,
  "scientific_query_replays": 0,
  "wall_seconds_including_load": 5.09814691595966
}
```

## Next highest-ROI action

Retain the live M244 proof state and use the fixed M116 status0 telemetry to choose a materially changed deletion; do not retry it.
