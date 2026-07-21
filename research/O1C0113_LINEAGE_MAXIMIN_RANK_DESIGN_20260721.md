# O1C-0113 — Lineage-factorized forbidden-state maximin rank

## Decision

O1C-0113 is a zero-solver, zero-Page retrospective conversion test over the
already sealed Page-23 logical registry.  It asks one narrow question before a
larger learned decoder or the sole fresh Page-23 call is authorized:

> Does the causal attic order complete public candidates in the direction of
> the historical target key when clause marginals are discarded and each
> chronological lineage votes as an independent rank expert?

The test consumes no fresh target, entropy, native solver work, science call,
MPS/GPU work, or Page.  Page 23 / lineage 36 remains unburned throughout.

## Frozen population and truth boundary

- Population: the exact 4,096 public-digest-derived decoys sealed before the
  reveal in O1C-0057.
- Public target: the exact eight-block Full-Round ChaCha20 publication from
  O1C-0057.
- Evidence: all 3,426 unique logical identities sealed by O1C-0110, grouped by
  the 23 chronological native-attic slots.  The 5, 84, 153, and 48 derived
  clauses are assigned to the native lineage that generated their proof.
- Truth: the already historical O1C-0057 reveal may be read exactly once, only
  after every decoy assignment, score matrix, control matrix, prefix score, and
  their hashes have been persisted in the score freeze.
- No sign, weight, temperature, clause subset, lineage subset, prefix, or gate
  may be selected after that read.

Lifecycle audit: after the reader formula, gates, design, and core implementation
had already been fixed, one metadata command accidentally parsed the historical
reveal file while returning only its top-level field names.  No key value or key
bit was exposed.  O1C-0113 therefore records one known metadata-only pre-freeze
file access and zero pre-freeze truth-key-material exposures instead of claiming
global zero access.  The formal executor must still persist and fsync its complete
score freeze before its sole truth-bearing read during the run.

Empty historical lineage slots are retained.  They emit the same neutral
midrank quantile for every candidate and therefore preserve chronology without
changing candidate order.

A native identity belongs only to its earliest chronological emission; later
duplicate occurrences never create another expert vote.  A derived identity
belongs only to the lineage of its generating proof.

## Forward assignment

For candidate key `k`, evaluate the exact public ChaCha20 forward circuit for
all eight contiguous counters using the immutable semantic map.  Shared key
variables remain `1..256`; internal variables use the published eight-block
remap.  This produces the exact spin assignment `x_v(k) in {-1,+1}` for every
variable requested by the primary or either control.  It is candidate-derived
public computation, not SAT solving and not target-intermediate leakage.

The frozen 2,981-variable scope contains 255 key variables and 2,726 internal
wire variables.  It contains zero counter, nonce, or final-output variables, so
this diagnostic cannot obtain a trivial rank by directly comparing a
candidate's output bits with the published target output.

## Clause and lineage reader

For logical clause `C`, let

```
d_C(k) = sum_{literal l in C} 1[x_abs(l)(k) = sign(l)]
z_C(k) = (2 d_C(k) - |C|) / sqrt(|C|)
```

`d_C` is the exact number of satisfied literals, equivalently the Hamming
distance from the complete forbidden trail encoded by `C`.  Each chronological
lineage is a maximin expert:

```
e_j(k) = min_{C in lineage j} z_C(k)
```

Higher `e_j` is better.  Before truth, only the complete `4096 x 23` raw
lineage-score matrix and its controls are frozen.  After the truth row is
appended, all 4,097 candidates receive the same descending midrank within each
lineage: if `b` candidates are strictly better and `t` candidates tie, the
rank is `b + (t + 1) / 2`.  The cumulative prefix reader is the A465-style rank
product of experts:

```
P_m(k) = exp(mean_{j < m} log((rank_j(k) - 0.5) / 4097))
```

Smaller `P_m` is better.  Prefixes are frozen at `1, 2, 4, 8, 16, 23`
chronological slots.  Truth insertion uses a conservative rank against the
sealed decoys only at the final-product stage,
`R=1+count(P_decoy <= P_truth)`.  Lineage ties are otherwise symmetric for
truth and decoys.

This is relational: it depends on complete clause coherence, the worst clause
per lineage, and cross-lineage rank agreement.  No unary key-polarity count or
bank sign enters the primary reader.

## Simultaneous controls

The same code path and all gates are frozen for:

1. **Key rotation:** every key literal coordinate is cyclically remapped
   `v -> 1 + (v mod 256)`; internal literals are unchanged.
2. **Block rotation:** key variables remain fixed while each internal variable
   endpoint is remapped from block `b` to `(b+1) mod 8` at the same local wire.

The unchanged O1C-0057 prefix-8 scalar score is retained only for pre-truth
orthogonality measurement.  It cannot choose or flip O1C-0113.

## Frozen classifications

The primary full-prefix historical truth rank is measured among 4,097 keys.

- `RETROSPECTIVE_LINEAGE_MAXIMIN_STRONG_SIGNAL` requires rank at most 40
  (the exact top-one-percent integer tier), both simultaneous controls outside
  that tier, and strict improvement from prefix 1 to prefix 23.
- `RETROSPECTIVE_LINEAGE_MAXIMIN_RANK_BREADCRUMB` requires rank at most 1,024
  (the exact top-quartile integer tier) and both controls outside that tier.
- Otherwise the result is
  `RETROSPECTIVE_LINEAGE_MAXIMIN_NO_ALIGNMENT`.

No classification is a recovery, posterior, attacker-valid entropy reduction,
or fresh replication.  A positive result promotes the unchanged reader to a
fresh target and candidate-generation integration.  A null result closes this
exact maximin/Rank-PoE projection and sends the next iteration to a BUILD-only
learned higher-order graph decoder; it does not invalidate the attic or Page-23
continuation engine.

## Resource ceiling

- Native/science/solver calls: `0`
- Fresh targets, entropy calls, Page burns: `0`
- Historical reveal-file reads: `1`, after freeze only
- Candidate forward executions: `4,097 * 8 = 32,776`
- MPS/GPU calls: `0`
- Peak RSS ceiling: `1,073,741,824` bytes
- Wall ceiling: `300` seconds
