# O1C0134 Shared Reverse-Operator Teacher

O1C0134 closes the concrete mechanism gap measured in O1C0133: forward and
delta auxiliaries trained a separate forward GSSM while the final-only reverse
GSSM received only a sparse 256-bit key loss. O1C0134 instead uses the exact
O1C0125 80-station quarter trajectory to train the **same reverse recurrent
operator** used at unknown-target inference.

## Two paths, one reverse machine

- **Teacher path:** starts from the public final block and predicts
  `x80, x79, ..., x0`. After each prediction, scheduled sampling chooses either
  the true just-predicted state or the model prediction as the next reverse
  input. The true trajectory is a training-only label/teacher.
- **Final-only path:** starts from the same public final block and recursively
  feeds only its own predictions. Its public API accepts one `FinalOnlyView`
  containing constants, counter/nonce, and standard feed-forward final.
- Both paths call the same `SharedReverseOperator` object, layer parameters,
  phase binding, operator phases, lane mixing, gates, and persistence state.

Teacher forcing decays by cosine schedule from `1.0` to `0.05` over 20,000
steps. Source embeddings distinguish public-final, teacher, and predicted
tokens, so decay can explicitly remove dependence on the teacher distribution.

## Direct transition objectives

O1C0133's weighted aggregate was dominated by unchanged inactive lanes.
O1C0134 makes the changed/active lanes first-class objectives:

- teacher active-state BCE;
- teacher active-delta BCE;
- final-only active-state BCE;
- weakly weighted, separately logged inactive-state and inactive-delta BCE;
- final-only 256-bit key BCE.

The evaluation record additionally contains teacher reverse BCE, final-only
state BCE for every depth and every target station `x0..x80`, final-only
internal `x1..x80` BCE by depth, key BCE/bit accuracy, byte accuracy, and exact
key count.

## Strict 768-bit attacker contract

At inference the model receives exactly:

- 128 fixed-constant bits;
- 128 public counter/nonce bits;
- 512 standard feed-forward output bits.

No key bit and no internal `x1..x80` bit is an inference argument. The CPU
preflight poisons all forbidden tensors and proves the final-only output is
bit-identical, proves there is no gradient path from final-only loss to an
internal tensor, audits the source trace, and verifies that teacher and
final-only losses produce non-zero gradients in the same recurrent parameter
families.

## Preflight only

```bash
python3 -u scratch/o1c0134_reverse_teacher/train_reverse_teacher.py \
  --self-test-only
```

No MPS job is launched by preflight. The prepared continuous command is:

```bash
env PYTORCH_ENABLE_MPS_FALLBACK=0 python3 -u \
  scratch/o1c0134_reverse_teacher/train_reverse_teacher.py \
  --output-dir scratch/o1c0134_reverse_teacher/run
```

`--max-steps 0` is the default: there is no wall-clock timeout. The learner
uses 16 structured word slots, bounded recurrent state independent of stream
length, deterministic indexed O1C0125 generation, fixed-dev hashing, exact
next-sample resume, a single-writer lock, durable JSONL, and atomic fsynced
checkpoints. SIGINT/SIGTERM checkpoint after the current optimizer step.
