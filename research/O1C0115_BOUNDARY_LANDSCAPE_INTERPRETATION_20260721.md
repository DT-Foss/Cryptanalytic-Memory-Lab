# O1C-0115 — Boundary-landscape interpretation

## Result

O1C-0115 is terminal `RETROSPECTIVE_BOUNDARY_NO_LOCAL_DIRECTION`.

The deterministic panel contains 40 wrong-key bases, eight at each Hamming
radius `8,16,32,64,128`, and every one of their 256 one-bit neighbors.  All
10,280 keys are distinct.  The primary mean within-base repair AUC is
`0.498175634`, with stratified 95% interval `[0.482091500, 0.513795713]`.
Every fixed-radius cluster interval includes `0.5`:

| Radius | Primary AUC | 95% cluster interval | Balanced direction accuracy |
|---:|---:|---:|---:|
| 8 | 0.513506 | [0.462122, 0.556635] | 0.518901 |
| 16 | 0.513273 | [0.475250, 0.549732] | 0.531771 |
| 32 | 0.488835 | [0.468251, 0.505353] | 0.494141 |
| 64 | 0.503034 | [0.488974, 0.516259] | 0.510742 |
| 128 | 0.490290 | [0.475805, 0.502485] | 0.491699 |

There are zero delta ties.  Two of 40 bases offer no improving injected-wrong
bit at all; zero bases are strict all-256-neighbor local minima because at least
one damaging move can still lower the scalar.  This distinction explains the
earlier shorthand “two false local minima”: they are repair minima, not strict
landscape minima.

The internal-block-rotation control is indistinguishable: mean AUC
`0.503007291`, interval `[0.488159007, 0.518050532]`.  Its per-radius AUCs are
`0.526281,0.513607,0.502677,0.485338,0.501629`; only radius 64 has an interval
strictly below half, in the wrong direction.

## What the exact-key basin means

The previously measured truth point remains real and sharp: its primary scalar
is `0.004440666246287`, and every one of its 256 one-bit neighbors is worse,
with score increase `0.058477..0.725996`.  Block rotation destroys that
concentration.  O1C-0115 now shows why this is not already inversion:

- away from truth, injected wrong coordinates do not receive systematically
  better repair deltas than already-correct coordinates;
- pooled score/distance correlation is weak and wrong-signed (Spearman
  `-0.039275`, Pearson `-0.060478`, log-score Pearson `-0.084034`);
- even the 40 base scores trend wrong-signed with radius (Spearman `-0.309345`);
- block rotation gives the same chance-level local behavior.

Therefore the scalar is a high-specificity supplied-candidate verifier basin,
not a transferable inverse gradient.  The exact-key effect is retained; only
scalar hill-climbing is closed.

## Reproducibility and resources

The formal reproduction uses config SHA-256
`592cb561d729fa314ef0a7ac499dace5ef838e2f319a03bed193097c4a576953`,
mask-manifest SHA-256
`884cbdff0064e63d983793d238863431ffd58cc64fddfb642e0fcc705c987431`,
and a 3,970-variable primary/block union.  It completes in 60.625357 internal
wall seconds (60.91 external) at 796,131,328 bytes peak RSS, with zero swaps,
solver calls, Pages, fresh targets, GPU or MPS work.  All capsule artifacts
verify.

Authoritative result SHA-256 is
`ca32a647d4ccf76887b6c75ab34e293139da6bb537eb1322e572d83ea9b9c637`;
capsule-manifest SHA-256 is
`f6d71a4f57daff7f26f0259b2a940e3b847cff668b16fbf62c4e2d43d3bb595b`.

## Decision

Do not repeat radii, masks, prefixes, signs or scalar combinations on this
historical target.  The cheapest mechanism change is not another global score:
retain, per coordinate, which chronological lineage and clause become active
minimum witnesses and how they respond to a local bit intervention.  Fit that
response only on BUILD targets, require target-LOO advantage over raw/local and
rotated controls, then carry a positive operator into a genuinely sealed target
and finally combine it with this exact-key verifier.

Attacker-valid recovered bits remain zero.  Page 23 remains unburned.
