# O1C-0114 — BUILD-frozen parent-criticality local reader

## Decision

O1C-0114 is the first direct bit-orientation test after O1C-0113 separated a
sharp complete-key verifier basin from an unusable scalar search direction.
It asks whether the already generated Full-Round parent-criticality stream
contains coordinate-local orientation that the earlier candidate-ranking
reader discarded.

No new proof stream, solver call, Page, fresh target, GPU, or candidate panel is
used.  Page 23 remains unburned.  The two DEVELOPMENT targets were consumed by
earlier project work, so even a positive result is a prospective transfer only
within the O1C-0114 branch, not independent fresh confirmation or recovery.

## Frozen BUILD reader

Only the four O1C-0043 BUILD fields and deterministically regenerated BUILD
keys selected the formula.  For each key coordinate, O1C-0114 accumulates
proof-parent roles 1 and 2 across four pivot classes:

- `all`: every accepted factor;
- `latent`: `abs(expected_pivot) > 256`;
- `self`: `abs(expected_pivot) == key_variable`;
- `pair`: another key variable.

Each class has `count += abs(score_units)` and `score += score_units`, producing
16 channels.  Every channel uses `sign(x) * log1p(abs(x))`, divided by its
per-target population standard deviation without subtracting a mean.  A
coordinate with no accepted factor remains exactly `p=0.5`.

Four-target leave-one-out BUILD NLL selected ridge `lambda=0.1` from the fixed
grid `[0.0003, 0.001, 0.003, 0.01, 0.03, 0.1, 0.3, 1.0]`.  The authoritative
primary state is exactly 17 little-endian f64 values, 136 bytes, SHA-256
`27121a6e3dee2d4852d31d3e5b392e77de79924661995344bc1f5cd37a8b82c0`.
Its BUILD-LOO result is 294/491 active bits and 0.685181237766151 nats/bit.

The matched raw-sign control was selected by the same BUILD-only grid at
`lambda=0.001`: 273/491 active bits and 0.687921726986175 nats/bit.  Its
two-f64 state is 16 bytes, SHA-256
`c592173eceadb51f4f06f673826d3bb353a42f94acc2e3a97aeecda837bf2382`.

Python 3.12/NumPy 1.26 and Python 3.13/NumPy 2 reproduce identical selections
and metrics.  BLAS changes only final coefficients below `1e-15`; the executor
checks a frozen `2e-14` tolerance and then emits the authoritative bytes above.

## One-shot DEVELOPMENT lifecycle

The held-out public-only fields contain 1,287 and 925 factors.  The executor:

1. verifies source, config, BUILD, state, and both DEVELOPMENT-field seals;
2. computes primary, raw-sign, and one-coordinate-rotated logits for all 512
   coordinates without a DEVELOPMENT key or label API;
3. persists and fsyncs the state bytes, six prediction vectors, config, and
   `prediction-freeze.json` in a new immutable capsule;
4. only then reads the exact 64-byte label artifact once, verifies SHA-256
   `4462b2d6321469cc4faf41f961ecc95499d265429e9923f526f3122195772dfd`,
   and computes the predeclared metrics;
5. performs no refit, sign flip, feature selection, threshold selection, or
   target-specific calibration after the read.

Lifecycle honesty: after formula and both state vectors were already selected,
one protocol-mapping command physically hashed the DEVELOPMENT label file but
displayed only its already published SHA-256.  It exposed zero key or label
bits.  O1C-0114 therefore records one known metadata/hash-only pre-freeze file
access, zero semantic label reads, and zero exposed label bits rather than
claiming a globally untouched pathname.

## Metrics, controls, and classifications

Primary metrics are pooled and per target:

- active-coordinate correctness;
- neutral-tie accuracy, assigning exactly one-half expected correctness to
  coordinates where the bounded reader emits no evidence;
- all-bit and active-bit NLL;
- Brier score and compression bits relative to `p=0.5`.

The controls are the BUILD-matched raw-sign reader and a fixed cyclic rotation
of every primary coordinate by one position.  No control is selected after
labels.

`CONSUMED_DEVELOPMENT_LOCAL_READER_STRONG_TRANSFER` requires both targets above
0.5 active accuracy, pooled active accuracy at least 0.57, primary all-bit NLL
at least 0.002 nat/bit better than `p=0.5`, and at least 0.001 nat/bit better
than both controls.  A correctly directed result above 0.5 that beats baseline
and both controls is retained as
`CONSUMED_DEVELOPMENT_LOCAL_READER_BREADCRUMB`; it is not discarded merely for
missing the strong tier.  Everything else closes this exact basis as
`CONSUMED_DEVELOPMENT_LOCAL_READER_NO_TRANSFER`.

No tier authorizes a recovered-bit count, full-key beam claim, SOTA claim, or
fresh replication.  A positive operator advances unchanged to a genuinely
sealed target.  A null result ends local role/pivot tuning and instead composes
a BUILD-only lineage-response or active-min-witness reader with the O1C-0113
complete-key verifier basin.

## Resource ceiling

- Solver/native/science calls: `0`
- Page burns and fresh targets: `0`
- DEVELOPMENT semantic label reads: `1`, after durable freeze
- Primary live state: `136` bytes (`152` including matched control)
- Wall ceiling: `30` seconds
- Peak RSS ceiling: `536,870,912` bytes
- MPS/GPU calls: `0`
