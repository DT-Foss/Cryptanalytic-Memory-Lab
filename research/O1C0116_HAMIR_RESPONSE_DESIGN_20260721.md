# O1C-0116 — HAMIR-16 active-witness intervention response

- **Attempt:** `O1C-0116`
- **Claim boundary:** BUILD-only representation test; no fresh target, key
  recovery, entropy reduction, Page consumption or solver call
- **Input:** four immutable public-only O1C-0043 H16 parent-criticality fields
- **Label lifecycle:** all response arrays and their aggregate freeze are made
  durable before deterministic BUILD labels are materialized

## Question

O1C-0114 shows that an unconditional 16-channel sum over proof-parent roles and
pivot classes fits the four BUILD targets but does not transfer to the two
opened DEVELOPMENT fields. O1C-0115 independently shows that the global
O1C-0113 inverse scalar is a supplied-candidate verifier, not a one-bit search
gradient.

The retained O1C-0043 field still contains exact original-clause identity,
ordered RUP parent role, signed pivot and the signed response of the bit-0 versus
bit-1 proof branches. It does **not** contain proof-event chronology, chain
membership, separate branch counts or event witnesses: extraction Counter-
aggregates and lexicographically sorts factors before serialization. O1C-0116
therefore makes no chronological-lineage claim. It tests the narrower remaining
question:

> Does the identity and branch response of the currently most endangered
> retained clause provide portable bit orientation after the unconditional sum
> has erased it?

## Label-free response stream

For each public target, derive exactly eight 32-byte anchor keys from the fixed
domain `O1C116/HAMIR/v1` plus the public-view digest and anchor ordinal. No
target key, label, radius, mask or selected candidate enters an anchor.

For every anchor and each key coordinate `i`, force the anchor bit to `b=0` and
`b=1`. Evaluate only the variables requested by the retained field through the
exact public ChaCha20 forward-assignment plan. For each of four fixed families

```text
parent role in {1,2} x sign(score_units) in {-1,+1}
```

score every available factor clause under branch `b` by

```text
z = (2 * satisfied_literals - clause_length) / sqrt(clause_length).
```

The active witness is the minimum `z`, with canonical factor identity as the
only tie breaker. A missing family emits no update.

Let `p` be the family's score sign and `psi(x)=x/(1+abs(x))`. The odd paired
amplitude is

```text
a = p * (psi(z0) - psi(z1)).
```

The phase is deterministically keyed by the **canonical unordered** pair of the
two witness identities plus role and score sign. Unordered identity is required:
swapping the forced branches must preserve phase and negate the amplitude and
complete state.

## Bounded HAMIR state

Each family writes the same amplitude/phase into two complex64 poles with fixed
retention `gamma=(1/2,7/8)`:

```text
Z <- clip_ReIm[-8,8](gamma * Z + a * phase).
```

After all eight anchors, real and imaginary components of four families by two
poles form exactly 16 real response channels per coordinate. The carried state
is independent of stream length:

| Component | Bytes |
|---|---:|
| `complex64[4,2,256]` response carrier | 16,384 |
| `uint8[256]` coverage | 256 |
| stream clock | 1 |
| basis commitment | 32 |
| **label-free carrier** | **16,673** |
| no-bias effective `float64[16]` residual readout | 128 |
| frozen O1C-0114 backbone (`float64[17]`) | 136 |
| **deployment total** | **16,937** |

Queries do not mutate the state. Branch swapping must negate raw features and
readout logits within the declared float32 accumulation tolerance.

## Four target-left-out identity-residual reader

Only after every primary/control panel and hash has been persisted are the four
deterministic BUILD labels regenerated. HAMIR is not allowed to replace the
stronger O1C-0114 local reader. It is tested only as an additive residual around
an exact identity branch.

For each outer fold, refit the O1C-0114 reader at its frozen `lambda=0.1` on the
other three complete targets and use its held-out logits as fixed offsets. Never
use the all-four-target 136-byte state as an outer-fold offset: that would leak
the held-out labels. Within those three training targets, generate three inner
target-left-out offsets by refitting O1C-0114 on the other two targets. Fit the
16-channel no-bias HAMIR correction with the fixed scale-invariant offset-ridge
rule

```text
residual target = y_signed - tanh(offset / 2)
ridge scale^2   = sum(X * X) / 16
standardized ridge regularization = 1
```

and obtain one raw inner-held-out correction for every BUILD bit. Select a
nonnegative correction strength from the predeclared grid `0..2` in steps of
`0.005`, breaking ties toward the smallest value. Exact `alpha=0` is therefore
the unchanged O1C-0114 identity branch. Refit backbone and residual on all three
outer-training targets and emit

```text
final_logit = O1C114_offset + alpha * HAMIR_raw_residual.
```

Any per-channel scaling and `alpha` are folded into the persisted 16 effective
weights; they do not create unaccounted deployment state. Training targets have
equal total weight for the O1C-0114 backbone. Unsupported HAMIR coordinates add
exactly zero residual; they retain the backbone logit rather than being reset to
probability one half.

The frozen O1C-0114 local and raw-sign BUILD target-LOO results remain explicit
baselines. Three matched HAMIR controls preserve anchor count, forward work,
state width and recurrence:

1. **identity erased:** phase depends only on anchor ordinal, role and sign;
2. **target salted:** witness-pair phase is coherent within a target but salted
   by its public digest, destroying cross-target identity alignment;
3. **key rotated:** the exact one-coordinate O1C-0043 key-endpoint rotation is
   applied before the same HAMIR extraction.

## Frozen decision gate

HAMIR advances unchanged only if all conditions hold:

- the primary residual beats its paired exact `alpha=0` identity arm by at
  least `0.003` nat/bit in target-balanced all-bit NLL;
- the primary paired NLL margin over identity is positive in at least three of
  four folds;
- pooled active accuracy is at least `305/491`;
- primary beats each matched HAMIR control by at least `0.002` nat/bit; and
- the primary paired NLL margin over each control is positive in at least three
  of four folds.

A primary-only pass supports lost witness-identity/response representation. If
identity-erased response also passes, response observability survives but exact
witness identity is not the missing component. If every learned arm selects
`alpha=0`, or the primary cannot improve on its fold-matched identity arm, the
retained H16 parent-factor response is closed without making a global claim
about raw proof chronology, other horizons or ChaCha20.

## Scope and next action

The formal run may deserialize only the four allowlisted BUILD fields and their
public sidecars. It must not read DEVELOPMENT/fresh labels or fields, invoke a
solver, consume Page 23, use GPU/MPS, or inspect a sibling project. A positive
gate freezes the exact 16-channel operator for one genuinely sealed target and
then composes its proposals with the O1C-0113 supplied-candidate verifier. A
null closes HAMIR-16 and moves to newly streamed raw chronological proofs or a
larger self-generated BUILD corpus, not another sign/width/radius sweep.
