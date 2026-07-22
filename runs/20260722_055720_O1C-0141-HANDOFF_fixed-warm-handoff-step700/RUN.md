# O1C Run O1C-0141-HANDOFF

- Schema: `o1c-run-capsule-v1`
- Status: `completed`
- Claim level: `VALIDATION`
- Git commit: `6b0b8cbdb1b8a8cc75fd138fa966dcaab6063dad`
- Started (Europe/Berlin): `2026-07-22T05:57:20.145189+02:00`
- Ended (Europe/Berlin): `2026-07-22T05:59:16.347594+02:00`
- Elapsed seconds: `116.202405`
- Command: `/Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python -u scratch/o1c0137_contrast_reverse_teacher/train_contrast_reverse_teacher.py --output-dir scratch/o1c0141_mps_anchor_transfer_fix/run --warm-start scratch/o1c0134_reverse_teacher/run/checkpoints/latest.pt`

## Hypothesis

A bounded synchronous transfer of temporary anchor tensors preserves exact anchor identities on MPS while keeping the shared reverse-core training path intact.

## Prediction

The repaired path reproduces the authoritative 0/1 contrast-coordinate pattern, yields finite shared-core gradients, loads the clean O1C-0134 model and optimizer exactly, and reaches a durable step-700 checkpoint.

## Controls

- Restart from sealed O1C-0134 step 660 rather than any O1C-0137 post-training checkpoint.
- CPU anchor labels are checked against authoritative row labels before transfer.
- Only the immutable metric prefix through checkpoint step 700 and first_trained.pt are sealed; active metrics/latest remain unsealed.
- No reveal, target key, irreversible page, or recovery claim is consumed.

## Budgets

```json
{
  "continual_run_remains_active": true,
  "device": "mps",
  "receipt_optimizer_steps_after_warm_start": 40,
  "receipt_processed_examples": 640,
  "wall_clock_timeout": null
}
```

## Pinned source hashes

- `clean_o1c0134_checkpoint`: `8d150f32996b7149336992c0ca137970739b8500c4a26985e63f5fdbda212cba`
- `first_trained_step700_checkpoint`: `089ccfbe2cbc4da1fdf2d9281893b12475011bd3603d1253759d83897ef914e2`
- `fixed_trainer_at_6b0b8cb`: `13f9691b6b2879a19feee501febb33f5c455cc8110232a4775635fd977443097`
- `mps_fix_receipt`: `39c6d2dacdd3727e80ce9131a4a731c07f0e8edfbc98b06ac094fbebf60989ae`
- `mps_fix_verifier`: `cb1e77beb21f8c918b3ac973e4d6857c481cea1d6772e3630efc0f343a5d96cf`
- `stable_metrics_prefix_lines_1_4`: `3d0e476d9d0c10b44598a3df969cca1d58047c519ccd9f0e6e7aa0d13ea8568d`
- `warm_handoff_result`: `0adb0b00aef45cebf5bb0e2bac2fcc9efd55301b15c980fad043fab77390b12b`

## Metrics

```json
{
  "active_latest_checkpoint_sealed": false,
  "active_whole_metrics_sealed": false,
  "classification": "FIXED_ANCHOR_PATH_CLEAN_WARM_HANDOFF_ACTIVE",
  "continual_trainer_active_at_receipt": true,
  "first_checkpoint_sha256": "089ccfbe2cbc4da1fdf2d9281893b12475011bd3603d1253759d83897ef914e2",
  "first_durable_step": 700,
  "first_logged_examples_per_second": 5.349162567713594,
  "optimizer_loaded": true,
  "post_fix_anchor_final_exact": true,
  "post_fix_anchor_public_exact": true,
  "processed_examples": 640,
  "recovery_claim": false,
  "stable_prefix_sha256": "3d0e476d9d0c10b44598a3df969cca1d58047c519ccd9f0e6e7aa0d13ea8568d",
  "warm_model_tensors_loaded_exactly": 57
}
```

## Next highest-ROI action

Let O1C-0141 continue without a wall timeout; evaluate later checkpoints under the repaired anchor contract without touching this immutable handoff capsule.
