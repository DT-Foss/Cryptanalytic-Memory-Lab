# O1C0133 Polyphase Quarter-Inverse Conveyor

O1C0133 trains on the validated O1C0125 ChaCha20 stream at quarter-round
granularity. Each record reconstructs `x0, x1, ..., x80` and the standard
feed-forward block. The learner keeps sixteen word-structured slots instead of
compressing the whole state into one flat recurrent vector.

## Model and objectives

- Two structured GSSM layers persist `16 × 96 = 1,536` float states per layer.
- Operator, double-round, lane-role, and evolving key-slot context condition
  MPS-safe real/imaginary channel-pair rotations. No complex dtype is used.
- The clean conveyor predicts the next state and XOR delta at all 81
  transitions. Active quarter-round words receive additional loss weight and
  separate metrics so unchanged-word copying cannot masquerade as progress.
- The reverse recurrence reconstructs the eight key words from one strict
  final-only view.

## Attacker schema

The attacker receives exactly 768 visible bits:

- the four fixed ChaCha constants at `x0`;
- the public counter and 96-bit nonce at `x0`;
- the standard 512-bit feed-forward block.

All 256 key bits and all internal stations `x1` through `x80`, including the
pre-feed-forward `x80`, are zero-valued and masked. The inverse API accepts only
public counter/nonce and the feed-forward block; no trajectory tensor is an
argument. A diagnostic sentinel confirms that exposing `x80` would trivially
recover `x0`, but `x80` never reaches the model.

## Validated data contract

The producer is:

```text
scratch/o1c0125_trajectory_stream/chacha20_trajectory_stream
```

O1C0133 requires format v1, `quarter` granularity, `delta` encoding, 80
checkpoints, and 5,304-byte records. The producer uses deterministic indexed
generation, eight threads, a bounded 16-slot ring, and 64-record producer
batches. The learner consumes 32 records per optimizer step by default.

The fixed dev set uses a separate deterministic seed and is rebuilt and hashed
before checkpoint resume. Training resumes from the exact next sample index.

## Preflight

Run the non-MPS preflight:

```bash
python3 -u scratch/o1c0133_polyphase_quarter_inverse/train_polyphase_quarter_inverse.py \
  --self-test-only
```

It validates the stream header, station ordering and inactive-word invariants,
feed-forward relation, key serialization, attacker mask, tensor shapes, and
finite CPU gradients.

## Start and automatic resume

Start continuous MPS training from the repository root:

```bash
env PYTORCH_ENABLE_MPS_FALLBACK=0 python3 -u \
  scratch/o1c0133_polyphase_quarter_inverse/train_polyphase_quarter_inverse.py \
  --output-dir scratch/o1c0133_polyphase_quarter_inverse/run
```

`--max-steps 0` is the default and has no wall-clock timeout. Running the same
command again automatically loads `run/checkpoints/latest.pt`, validates the
configuration and fixed-dev hash, restores model/optimizer/RNG state, and
restarts O1C0125 at the checkpointed `next_sample_index`. A non-blocking lock in
`run/trainer.lock` prevents concurrent trainers from sharing the output.

## Graceful stop contract

Request a durable stop with:

```bash
kill -TERM "$(cat scratch/o1c0133_polyphase_quarter_inverse/run/trainer.lock)"
```

SIGTERM and SIGINT only set a stop flag. The trainer completes the current
optimizer step, closes its bounded O1C0125 child stream, evaluates fixed dev,
atomically writes a final checkpoint, fsyncs the checkpoint directory, appends
and fsyncs a `shutdown` JSONL record, then exits. Checkpoints are written via a
same-directory temporary file, file `fsync`, `os.replace`, and directory
`fsync`. Metrics are appended and fsynced every 20 steps; checkpoints are
durable every 50 steps by default.

## Default resource envelope

- Trainable parameters: 269,248.
- Persistent recurrent state: 1,536 scalars per layer, 9.6× O1C0129's flat
  160-state bottleneck.
- Batch size: 32; sequence: 82 stations × 16 words × 32 bits.
- One encoded sequence tensor: approximately 15.375 MiB.
- Conservative modeled training allocation: approximately 281 MiB.
- Recommended practical MPS budget including allocator/runtime headroom:
  0.5–0.8 GiB.
- O1C0125 producer ring: approximately 5.2 MiB.

O1C0129 weights are not shape-compatible with the word-slot architecture.
Functional distillation is deliberately not enabled: O1C0129's inverse head did
not transfer on its frozen holdout, while O1C0133 can learn forward dynamics
directly from the exact operator-level stream.
