# O1C Run O1C-0141-PROSPECTIVE

- Schema: `o1c-run-capsule-v1`
- Status: `completed`
- Claim level: `VALIDATION`
- Git commit: `208f5bb0108ec6e50be27654eee0c7a362ce6428`
- Started (Europe/Berlin): `2026-07-22T07:15:44.850356+02:00`
- Ended (Europe/Berlin): `2026-07-22T07:15:44.891535+02:00`
- Elapsed seconds: `0.041179`
- Command: `/Library/Frameworks/Python.framework/Versions/3.13/bin/python3 scratch/o1c0141_prospective_finalization/verify_and_capsule.py --write-capsule`

## Hypothesis

The fixed prospective 4x256 output-only panel tests whether the step-1784 teacher-trained state transfers beyond internal supervision.

## Prediction

A transferable inverse signal requires above-chance sign evidence, better-than-uniform pivot rank, and improvement over the sealed step-660 baseline.

## Controls

- seal the pre-encoded step-1784 and step-660 checkpoints byte-for-byte
- require all scientific gates and the public-output-only inference contract
- recompute sign, pivot, paired deltas, exact binomial evidence, and McNemar evidence
- perform no model inference, solver call, target/reveal read, or process signal

## Budgets

```json
{
  "maximum_model_inference_runs": 0,
  "maximum_process_signals": 0,
  "maximum_solver_calls": 0,
  "maximum_target_or_reveal_reads": 0
}
```

## Pinned source hashes

- `baseline_checkpoint`: `8d150f32996b7149336992c0ca137970739b8500c4a26985e63f5fdbda212cba`
- `curriculum_reader`: `60cf601be1e3a23531b24edece14d969a58a2dd8115a75b1a44786d4375e20bc`
- `curriculum_source`: `8c68ca6be7759d66fb342ab0c2a73d1bab8fde9e26e4acc9aeb8089104bfcb39`
- `evaluator`: `1d02a0e31423ecf629243b062987b90530872db602c9c5cc69ec9dfe277ab81b`
- `fix_result`: `39c6d2dacdd3727e80ce9131a4a731c07f0e8edfbc98b06ac094fbebf60989ae`
- `result`: `9b3f2018d37d0089ccc7889507c81f4a7d5e6710723082d0d6f9a8daef73e413`
- `target_checkpoint`: `c4f3215fdac51412f433dcb24e1b158387fe54c1f42551f91b3e798ce544038c`
- `trainer`: `13f9691b6b2879a19feee501febb33f5c455cc8110232a4775635fd977443097`
- `verifier`: `a8200567a85529b10266a11a3eb2034d8127081799c2a2cae5f32b23702a1949`

## Metrics

```json
{
  "anchors": 4,
  "baseline_flip_bit_accuracy": 0.5222511291503906,
  "baseline_flip_key_bce": 0.6930219531059265,
  "baseline_pivot_rank_mean": 128.1728515625,
  "baseline_sign_successes": 493,
  "flip_rows": 1024,
  "flips_per_anchor": 256,
  "mcnemar_p_greater": 0.36067668740826075,
  "model_inference_runs_during_finalization": 0,
  "process_signals": 0,
  "recovered_keys": 0,
  "scientific_gate_all_true": true,
  "solver_calls": 0,
  "target_flip_bit_accuracy": 0.5125694274902344,
  "target_flip_key_bce": 0.7051131725311279,
  "target_minus_baseline_bce": 0.012091219425201416,
  "target_minus_baseline_bit_accuracy": -0.00968170166015625,
  "target_minus_baseline_pivot_rank": 2.3671875,
  "target_pivot_rank_mean": 130.5400390625,
  "target_sign_accuracy": 0.490234375,
  "target_sign_p_greater": 0.7441585538435772,
  "target_sign_successes": 502
}
```

## Next highest-ROI action

Retain the clean prospective null as a routing breadcrumb; continue architectural iteration without claiming output-only inverse transfer or recovery.
