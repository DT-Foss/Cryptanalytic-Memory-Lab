# O1C-0113 — Lineage-maximin rank interpretation

## Result

O1C-0113 is terminal as
`RETROSPECTIVE_LINEAGE_MAXIMIN_NO_ALIGNMENT` under its frozen direction and
controls.  The historical Full-Round 256-bit truth ranks last among the exact
4,097-candidate joint population at the full 23-lineage primary prefix:

| Arm | P1 | P2 | P4 | P8 | P16 | P23 |
|---|---:|---:|---:|---:|---:|---:|
| primary | 4,097 | 4,097 | 4,007 | 4,007 | 4,094 | 4,097 |
| key-literal rotated | 4,097 | 4,097 | 3,984 | 3,984 | 4,095 | 4,097 |
| internal-block rotated | 1,594 | 1,681 | 1,489 | 1,489 | 2,351 | 2,264 |

The top-40 strong and top-1,024 breadcrumb gates both fail.  The O1C-0057
prefix-8 score and O1C-0113 primary prefix-23 order are effectively orthogonal
(`Spearman=-0.0249672161`).  This exact higher-is-better maximin/Rank-PoE
projection is closed without a sign, clause, lineage, prefix, temperature or
gate sweep.

## What the extreme opposite rank means

The result is not an ordinary middle-rank null.  On 13 of the 14 nonempty
primary lineages the truth has descending lineage rank exactly 4,097.  The
frozen reader rewarded large standardized literal-satisfaction distance from a
forbidden trail.  The data instead place the true forward trajectory unusually
close to the boundary of the long target-derived no-goods.

One explicitly post-result diagnostic reverses only that already measured
ordering, with no refit or subset selection.  It is not part of the O1C-0113
classification:

| Exploratory lower-is-better arm | P1 | P2 | P4 | P8 | P16 | P23 |
|---|---:|---:|---:|---:|---:|---:|
| primary | 1 | 1 | 1 | 1 | 1 | 1 |
| key-literal rotated | 1 | 1 | 1 | 1 | 1 | 1 |
| internal-block rotated | 2,515 | 2,903 | 3,187 | 3,187 | 2,364 | 2,451 |

This is a strong mechanism breadcrumb but not a promoted signal.  Direction was
observed after truth, and the key-literal rotation remains rank 1 because the
large internal-wire component dominates the few direct key endpoints.  The
block rotation destroys the concentration, locating the phenomenon in the
correct block-local internal trajectory rather than in an unconditional key
literal marginal.

The cheapest next question is therefore not another global sign flip.  It is
whether the unchanged boundary-proximity scalar supplies useful *local search
direction*: from a wrong key, does flipping an actually wrong coordinate improve
the score more often than flipping an already correct coordinate?  A positive
consumed-target landscape result would justify freezing that direction on BUILD
targets and evaluating it prospectively; a null would classify the rank-1
effect as candidate verification without inversion leverage.

## Lifecycle and resource boundary

- Formula, controls, population and gates were source-frozen at commit
  `04aa684` before the formal run.
- One earlier metadata command parsed the reveal file but exposed only its
  top-level field names.  The record therefore declares one metadata-only
  pre-freeze file access and zero pre-freeze truth-key-material exposures.
- The formal process fsynced its assignment, raw-score, control and prefix
  artifacts before its sole truth-bearing read.
- Scope: 255 key variables, 2,726 internal variables and zero output, nonce or
  counter variables.  Direct output equality cannot create the measured rank.
- Work: 4,096 decoy keys plus truth, eight Full-Round blocks each, zero solver,
  Page, fresh-target, GPU or MPS calls.
- Resource: 29.924596 s in-capsule wall, 681,492,480 B peak RSS, within the
  frozen 300 s / 1 GiB limits; external `/usr/bin/time` reports 30.13 s.
- Page 23 remains fresh and unburned.
- Capsule: 29 manifest-bound members including the manifest, 4,938,706 B before
  the manifest, manifest SHA-256 `471c5e36…`.

## Claim boundary

O1C-0113 does not recover a key, generate a candidate, establish a posterior,
reduce attacker-valid entropy, or authorize a SOTA recovery claim.  It closes
one exact orientation and reveals one testable relational boundary mechanism.
The raw score matrices remain useful for that next test; the opened target may
only be used for clearly labelled consumed-target diagnostics.

