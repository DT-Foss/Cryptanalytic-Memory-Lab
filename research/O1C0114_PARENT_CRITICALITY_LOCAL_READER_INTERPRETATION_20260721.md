# O1C-0114 — Parent-criticality local-reader interpretation

## Result

O1C-0114 is terminal
`CONSUMED_DEVELOPMENT_LOCAL_READER_NO_TRANSFER`.

The exact 136-byte BUILD-only reader transfers to 135/281 active DEVELOPMENT
coordinates (`48.0427046%`).  Its pooled all-bit NLL is
`0.697488123400910` nats/bit, `0.004340942840965` worse than `log(2)`, for
`-3.206480235` compression bits across the 512 evaluated bits.  Both targets
are below the frozen active-accuracy gate:

- `development-0000`: 75/151 (`49.6688742%`), NLL `0.696323956449900`;
- `development-0001`: 60/130 (`46.1538462%`), NLL `0.698652290351920`.

No post-label sign flip, feature edit, calibration, coordinate selection, or
refit is authorized.  The exact role-1/2 × pivot-class local basis is closed.

## Controls and the shifted breadcrumb

The matched raw-sign control scores 151/281 (`53.7366548%`) but remains
overconfident in the wrong places: pooled NLL `0.700423103930576`, worse than
both the half baseline and primary.

The predeclared one-coordinate rotation scores 155/281 (`55.1601423%`) with
NLL `0.688047077199350`, or `+3.767241639` compression bits relative to half.
It is better than primary by `0.009441046202` nat/bit.  This cannot rescue the
primary and is not a recovered-bit claim: it was a negative control on two
historically consumed targets, one target is only 63/130 (`48.4615385%`), and
the control supplied no fresh confirmation.

A zero-cost BUILD-only shift audit immediately rejects a global indexing bug or
portable `+1` operator.  Across the four target-LOO BUILD folds, shift 0 remains
the unique best NLL at `0.685181237766151` with 294/491 (`59.8778004%`), while
shift `+1` falls to `0.697825798602649` and 254/491 (`51.7311609%`).  Therefore
the DEVELOPMENT rotation is retained only as evidence that nonlocal causal
response may matter; it does not authorize a shift sweep on opened labels.

## Lifecycle and resources

Commit `afafde7` freezes the formula, states, config, gates, controls and runner
before the sole semantic DEVELOPMENT-label read.  Six complete logit vectors,
both state payloads and prediction-freeze SHA-256
`f282aba171801ab4110ec21de1a6e06b28b0aecd3cc3f2929dc69ae2d10858fa`
were durably written first.  The run records zero semantic label reads before
freeze, one afterward, one earlier metadata/hash-only pathname access, and zero
exposed label bits before freeze.

The formal executor used `0.041255` internal wall seconds and 42,205,184 bytes
peak RSS; external measurement was 0.18 seconds and 42,254,336 bytes.  It made
zero solver, Page, fresh-target, GPU or MPS calls.  All capsule members verify.

Authoritative result SHA-256 is
`1113c676b7940c74eaa00bd7928ecd3d5f713112ac76bf035069fd3fea3fa11d`;
capsule-manifest SHA-256 is
`23abd88c5d67aa88ed51802b35404b92c615674e3bcc92802cb22fb1ffcfeb5d`.

## Decision

Do not resweep roles, ridge values, scalar signs, or coordinate shifts on these
opened DEVELOPMENT labels.  O1C-0113 and O1C-0114 jointly identify the next
representation change:

1. retain O1C-0113 as a supplied-candidate verifier basin, not a gradient;
2. preserve parent-criticality factors, but stop collapsing each coordinate to
   one unconditional local logit;
3. on BUILD only, expose lineage-specific response and the identity/geometry of
   active minimum witnesses, then require target-LOO gain before any new target;
4. compose only a positive local operator with the exact verifier/beam path.

Attacker-valid recovered bits remain exactly zero.  Page 23 remains unburned.
