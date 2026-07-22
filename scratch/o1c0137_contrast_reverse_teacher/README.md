# O1C-0137 Contrast Reverse Teacher

O1C-0137 is the form-compatible contrast successor to the live O1C-0134
shared reverse teacher. It changes neither the 20-round ChaCha20 relation nor
the attacker input. It changes how generated training examples are organized
and how evidence is delivered to the same reverse machine.

This directory is preflight-only. No MPS or continual run was launched while
preparing it, and O1C-0134 was not stopped or modified.

## Exact O1C-0134 warm start

`ReverseTeacherModel` retains the complete O1C-0134 parameter/module names,
shapes and order. Its state dictionary therefore accepts an O1C-0134
checkpoint with `strict=True`. O1C-0137 adds no trainable contrast head: the
contrast losses act directly on the existing final-only key logits, so both
the 57 model tensors and AdamW state can continue exactly.

The only recurrent implementation change is executional. O1C-0134 constructs
role tensors and Python index lists and performs indexed setitem throughout
each 81-station rollout. O1C-0137 freezes role IDs and active-lane indices as
non-persistent device buffers and uses `index_select`/`index_copy`. The buffers
do not appear in the state dictionary. CPU parity is tested against the actual
O1C-0134 class after loading identical weights.

## O1C-0135 curriculum

The trainer compiles the sealed O1C-0135 native source into its own output
directory and consumes the deterministic 374-member default groups:

- one anchor;
- all 256 single-keybit flips;
- 32 Gray members;
- 32 local multi-bit members;
- 16 repeated-word/low-K members;
- 37 independent uniform members.

Groups are split into fixed 16-member minibatches. Every record retains its
exact sample, group and member IDs. `next_sample_index`, processed-example
count and the bounded anchor cache are stored atomically in every checkpoint,
so a resume in the middle of a group continues the identical record and
teacher ratio.

The cache retains at most two anchors and stores only their public
counter/nonce, final block and training key label—7,168 bytes at capacity. It
does not retain internal trajectories. If a deliberately chosen fresh start
begins inside a group, that group's deterministic anchor record is fetched
once from O1C-0135.

O1C-0137 also freezes a metadata-only
`o1c0137-exact-contrast-operator-feedback-hook-v1` event boundary for a later
exact-solver bridge. Runtime ingestion and derived-square/contrast-pair reward
are deliberately disabled here; that coupling belongs to the planned
O1C-0139 successor and does not enlarge this preflight.

## Dense teacher plus final-only contrast

O1C-0137 keeps O1C-0134's dense reverse objectives on the shared operator:

- active/inactive station-state BCE;
- active/inactive causal-delta BCE;
- scheduled reverse teacher rollout;
- recursive strict final-only rollout;
- 256-bit final key BCE.

For a generated member `m` and its group anchor `a`, both are separately run
through the strict final-only API. Let `z_m` and `z_a` be their 256 key logits.
For every key coordinate changed by the curriculum, O1C-0137 minimizes

```text
softplus(-(2*k_m-1) * (z_m-z_a))
```

so the public-output intervention must move the true flipped keybit logit in
the correct direction. Coordinates unchanged relative to the anchor receive a
separately weighted smooth-L1 consistency loss on `z_m-z_a`. Family means are
balanced before being combined, preventing uniform members from drowning the
single-bit signal.

Training and development logs separately report row count, sign accuracy,
orientation loss and unchanged-coordinate consistency for single, Gray,
local, low-K and uniform members. Single-bit rows additionally report the
rank of the true pivot by absolute logit change and pivot sign accuracy.

## Faster teacher schedule

The teacher ratio is a deterministic function of processed O1C-0135 examples,
not optimizer steps or wall time:

| Completed groups | Teacher ratio |
|---:|---:|
| 0 | 1.00 |
| 2 | 1.00 |
| 8 | 0.50 |
| 24 | 0.15 |
| 48 | 0.05 |

Cosine interpolation connects the stages. With the default group size, the
schedule reaches 0.05 after 17,952 examples. Even at the measured legacy rate
of three keys/s this is about 1.66 hours, rather than roughly 30 hours for the
old 20,000-step, 16-key schedule. Logs expose remaining examples and the
wall-time estimate at both the legacy and observed rates.

## Strict attacker contract

The public final-only method has exactly one argument, `FinalOnlyView`, and
receives only:

- 128 fixed ChaCha constant bits;
- 128 public counter/nonce bits;
- 512 bits of the standard final feed-forward block.

Keys, anchor keys, contrast metadata and x0..x80 internal states are generated
training labels. Internal trajectories drive dense station/lane causal-delta
auxiliaries but are never an input to the final-only member or anchor rollout.
The preflight poisons forbidden tensors and checks both output invariance and
absence of a gradient path.

## Bounded preflight

```sh
python3 scratch/o1c0137_contrast_reverse_teacher/verify_preflight.py
```

The preflight compiles O1C-0135 in a temporary directory, executes CPU-only
parity, poison, dense-plus-contrast gradient, all-family logging,
mid-group-checkpoint, exact-source-resume, group-boundary/cache eviction,
warm-load and resource tests. It also invokes the real trainer entry point for
exactly one two-record CPU minibatch and requires `baseline -> shutdown`, the
next-sample coordinate 2 and a persisted checkpoint before writing
`PREFLIGHT.json`. It deliberately does not probe MPS while O1C-0134 owns it;
the report includes the modeled per-rollout host-index operation reduction and
CPU timing instead.

## Prepared continual command—not launched by preflight

```sh
env PYTORCH_ENABLE_MPS_FALLBACK=0 python3 -u \
  scratch/o1c0137_contrast_reverse_teacher/train_contrast_reverse_teacher.py \
  --output-dir scratch/o1c0137_contrast_reverse_teacher/run \
  --warm-start scratch/o1c0134_reverse_teacher/run/checkpoints/latest.pt
```

`--max-steps 0` runs continuously without a wall-clock timeout. A positive
value means that many additional O1C-0137 minibatches even when the imported
O1C-0134 optimizer step is already nonzero. SIGINT/SIGTERM checkpoint after
the current minibatch. All native binaries, locks, metrics and checkpoints are
created under the selected O1C-0137 output directory.
