# O1C Run O1C-0137-INVALIDATED

- Schema: `o1c-run-capsule-v1`
- Status: `failed`
- Claim level: `RETROSPECTIVE`
- Git commit: `a96878cf918c976cc3984d42b4d54384d3fc6da8`
- Started (Europe/Berlin): `2026-07-22T05:34:32.060531+02:00`
- Ended (Europe/Berlin): `2026-07-22T05:51:08.063516+02:00`
- Elapsed seconds: `996.002985`
- Command: `/Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python -u scratch/o1c0137_contrast_reverse_teacher/train_contrast_reverse_teacher.py --output-dir scratch/o1c0137_contrast_reverse_teacher/run --warm-start scratch/o1c0134_reverse_teacher/run/checkpoints/latest.pt`

## Hypothesis

Grouped member-anchor contrasts can train the shared reverse core from the clean O1C-0134 state when anchor labels and public inputs reach MPS exactly.

## Prediction

Anchor plus single-flip rows preserve a 0/1 changed-coordinate pattern on MPS and all contrast updates are computed from authoritative anchors.

## Controls

- Warm origin is the sealed O1C-0134 step-660 checkpoint.
- Keys and internal trajectories remain training labels and are absent from final-only inference.
- The terminal log and checkpoints are retained but invalidated after the transfer-lifetime failure was reproduced.
- No reveal, target key, irreversible page, or recovery claim is consumed.

## Budgets

```json
{
  "device": "mps",
  "optimizer_steps_after_warm_start": 390,
  "processed_examples": 6240,
  "wall_clock_timeout": null
}
```

## Pinned source hashes

- `clean_o1c0134_checkpoint`: `8d150f32996b7149336992c0ca137970739b8500c4a26985e63f5fdbda212cba`
- `frozen_terminal_metrics`: `c777cfed8e14d7cb6b31c8b2efe48222c92b3d03e1008bc5d513be67cbeddaec`
- `invalidated_step1050_checkpoint`: `04e1557669ad808e04ae9ab96cb0d0d3f1ae7fb2eb3ff137941ab172dd218c3d`
- `invalidation_result`: `3e182673497e095cb6f02c5d3208c300be54b61c7f969ec4ba3f82d3fcdd6e73`
- `mps_fix_receipt`: `39c6d2dacdd3727e80ce9131a4a731c07f0e8edfbc98b06ac094fbebf60989ae`
- `pre_fix_trainer_at_a96878c`: `e8b1e582c2dbf55d34ee8216b561968b22bc025cfbd415987d00f7cd721a3288`

## Metrics

```json
{
  "classification": "INVALIDATED_MPS_ANCHOR_TRANSFER_NEGATIVE_BREADCRUMB",
  "clean_process_exit": true,
  "final_step": 1050,
  "processed_examples": 6240,
  "recovery_claim": false,
  "terminal_checkpoint_sha256": "04e1557669ad808e04ae9ab96cb0d0d3f1ae7fb2eb3ff137941ab172dd218c3d",
  "terminal_metrics_sha256": "c777cfed8e14d7cb6b31c8b2efe48222c92b3d03e1008bc5d513be67cbeddaec",
  "valid_checkpoint_for_continuation": false
}
```

## Next highest-ROI action

Never resume the invalidated checkpoint; use O1C-0141 restarted from the clean O1C-0134 checkpoint and retain O1C-0137 only as a negative engineering breadcrumb.
