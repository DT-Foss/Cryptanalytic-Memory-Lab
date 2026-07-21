# Active Goal — O1-256 Living Inverse

Recover and independently verify a uniformly random 256-bit key from a standard
20-round ChaCha20 public relation using only counter, nonce and output at attack
time. `SOTA` remains the target: a reproducible reduction of the best known
full-round 256-bit attack frontier and ultimately an exact verified key.

SOTA is a frontier, not a Boolean label reserved for the final key. Exact
256-bit recovery is the uncompromised north star, but a stable held-out bit or
joint-relation advantage, entropy reduction, true-key rank gain, smaller
effective residual domain or lower time-to-hit is real progress when it
transfers to unseen uniform keys under equal attacker work. A sub-256 result may
itself be a frontier result if it improves the strongest comparable full-round
attack; it is not renamed full recovery. Synthetic mechanism passes and
BUILD-only gains remain useful engineering evidence but are labelled as such.

## Attack architecture

Keep the already-working public ChaCha evaluator and exact verifiers frozen. Use
O1 as a bounded streaming evidence state and pursue two complementary decoders:

1. **Factorized completion:** eight public ChaCha blocks enter O1; holographic
   coordinate queries emit logits for key bits `52..255`; an exact top-K
   completion frontier feeds the unchanged A525/A526/A528 W52 engine.
2. **Relational completion:** O1 emits soft unary and joint scores; an exact
   ChaCha/SAT or factor-graph adapter combines them with attacker-valid algebraic
   relations and searches joint key configurations directly. This path may
   reduce the residual domain without first predicting 204 independent bits.

O1's output contract is deliberately broader than 256 independent binary
posteriors. The bounded state may expose unary confidence, sparse signed joint
factors, proof-ancestry identity and live search-control state. Coordinate logits
are one reader of that state, not the definition of the inverse architecture.

### Continuous-learning contract

The original O1 implementation confirms two distinct timescales that must not
be conflated. Its GSSM latent `Z` persists across chunks at bounded size, while
weight learning occurs only in explicit optimizer steps; inference-only bridge
scripts do not silently update weights. CryptO1 therefore runs one continuous
state lineage per immutable `(formula, event encoder, phase basis)` and may also
perform explicit online optimizer steps on self-generated training streams.

Hot reader weights, query operators and temperatures apply immediately to the
same state. Cold formula/encoder/phase changes create a versioned fork and replay
the append-only event ledger; they never reinterpret an incompatible state. A
restartable checkpoint includes model weights, optimizer, carried state, stream
cursor, RNG, source scheduler and replay deck rather than weights alone.

Reuse O1's implemented `active-lp` learning-progress scheduler and bounded hard-
example replay as the first control policy. Sources are clause families, key
coordinate groups, carry signatures, proof motifs and public-output segments;
surprise and improvement decide what the living learner sees next. This is the
default 24/7 path around the next A518B assumption-core/key-clause stream, not an
isolated framework project and not a substitute for exact public verification.

A526 is a retained terminal engine, not the definition of the entire problem.
Its native contract remains coordinates `0..51` residual and `52..255` fixed,
but a useful joint decoder may target another residual geometry or hand a
smaller constrained domain to a general exact verifier. Requiring A526's 204
fixed bits before acknowledging progress would force the upstream model to solve
almost four fifths of the key exactly before the backend contributes; that
contract is never the sole promotion gate again.

A513's zero-sum bases and A518B's K4,4 frame are exact equivalent compilations of
the same public relation, not dozens of independent information bits. Their
value is solver conditioning, proof-trajectory diversity and joint addressing.
They may guide a relational decoder, but their rows must never be counted as new
entropy removal merely because the equation is written in several bases.

## Progress ladder

Every real run uses standard full-round ChaCha20 with all 256 key bits unknown at
deployment and reports the strongest level it actually reaches:

1. held-out cross-entropy below the 256-bit random baseline or stable transferable
   coordinate/parity advantage;
2. higher probability or lower rank for the true joint configuration under an
   attacker-computable constrained decoder;
3. measured domain reduction, effective residual width or time-to-hit advantage
   against equal-work search;
4. the exact key enters a tractable beam or residual engine;
5. exact key recovery followed by independent public ChaCha verification.

Results below level five are not called full recovery, but they are not discarded
when they provide a reproducible frontier gain. Conversely, `180/204` correct
bits is not automatically useful: it counts only if confidence/joint structure
turns it into less real search work than the baseline.

Every rung may earn the next iteration. A result qualifies as a cryptanalytic
frontier advance when it beats the strongest comparable attacker-valid baseline
on one of the declared metrics under equal work; exact recovery is the highest
rung, not a prerequisite for measuring the lower ones. Representation transfer
that has not yet improved rank or search work remains a useful mechanism result
and breadcrumb, not a fake SOTA claim and not a worthless null.

## Execution priority

1. Build the smallest relational-completion test that consumes a frozen public
   O1 field plus one exact ChaCha representation and measures true-key joint
   rank, proven domain reduction or equal-work time-to-hit. Reuse A513/A518B as
   compiler geometry; do not claim they supply independent constraints.
2. Do not repeat A500's fixed parity-marginal decoder or A503's target-aligned
   Jacobian remainder model: both already failed exact held-out transfer. The new
   test must couple the soft field to target-specific exact solver search or
   proof-derived joint factors, not merely rescore a static parity catalogue.
3. Keep factorized completion available for a genuinely new positive evidence
   source, but do not scale O1C-0036's raw-output reader. Promote whichever path
   first produces transferable attacker-valid reduction.
   Hybridize only after one component has a measured effect.
4. Do not rebuild a working residual evaluator, verifier or ChaCha generator.
   Change upstream evidence or the completion geometry only.

## Iteration rule

- Discovery is explicitly two-stage. **Stage A** is a reversible BUILD-only
  scratch with a `SCRATCH-*` identity, one outcome metric and only the matched
  controls/invariants required to answer the new mathematical question. It gets
  no O1C number, broad regression suite, immutable capsule, DEVELOPMENT/fresh
  target or publication lifecycle. Before the gate passes it may add only the
  scratch implementation and one compact result artifact: no numbered `src/`
  module, numbered test family, run capsule, ATTEMPT_LOG or RESULTS_INDEX entry.
  A null closes immediately; a borderline result may receive exactly one
  predeclared discrimination test.
- **Stage B** begins only after a directed Stage-A effect beats identity and its
  mechanism-specific controls. The operator is then frozen unchanged, receives
  a monotone O1C identity and proportional tests/capsule, and may earn
  DEVELOPMENT followed by a fresh sealed target. “Substantive iteration” in
  older project text means this promoted or irreversible stage, not every
  exploratory scratch.
- Irreversible Page burns, target-label reveals, destructive native calls and
  provenance/state publications remain fail-closed regardless of runtime. The
  scratch shortcut never weakens those boundaries.
- A positive consumed result at any progress-ladder level earns one unchanged
  consumed repeat. A repeated positive earns one fresh sealed uniform target.
- A failed repeat closes that exact mechanism. Record one terse do-not-repeat
  entry and pivot; a negative result is not a milestone or a reason for ceremony.
- Do not use exact `204/204` as the only promotion gate. Also promote a stable
  entropy, joint-rank, residual-width or time-to-hit gain that survives the same
  equal-work boundary.
- Before a positive effect, retain only four hard gates: all target key bits are
  unknown, target labels never enter deployment, scored work is matched, and all
  sibling projects remain strictly read-only.
- Broad controls, independent replication and publication hardening follow a
  real effect. They do not precede every exploratory run.
- Bookkeeping is proportional: one machine-readable result and one resume line
  per paid run. Tests and adapters support the run but never count as the result.
- Optimize attempts that execute distinct hypotheses, not green-check or
  document count. Reuse an existing exact sensor/evaluator whenever possible;
  build infrastructure only when a concrete experiment cannot be expressed
  correctly without it.
- Enforce substrate diversity as a scientific gate. Two consecutive nulls in
  one super-substrate force the next scratch onto a different information
  source, and at least every second discovery question must directly measure
  key/byte/joint-candidate rank, effective domain or equal-work time-to-hit.
  Faster representation-only nulls do not satisfy that quota.
- Scope every negative to its complete applicability fingerprint: mechanism
  source, upstream evidence/state architecture, dataset, budget and gate. Close
  same-state rescue sweeps, not the mechanism for eternity. Reopen a frozen
  downstream adapter only after a material upstream-state change and record the
  old/new fingerprints plus the causal reason a different outcome is possible.

## Current boundary

The active inverse boundary is now past O1C-0114--0118 and both unnumbered RUP
scratches. `SCRATCH-RUP-PUBLIC-PATH-A` retained the previously missing exact
public output `(lane, bit, value)` anchor and ordered semantic ancestry, but its
four-target BUILD-LOO primary worsens O1C-0114 identity NLL from `0.685181238`
to `0.686509045` (`-0.001327807` nat/bit gain), with `0/4` positive folds. It
also loses to path-order destruction and +1 coordinate rotation. This fixed
256-bucket public-path sensor plus ridge readout is closed without a width,
bucket, horizon or reader sweep. That is an operational ROI decision, not a
proof that every possible unary public-path representation is null.

The first orthogonal carry-domain cheap kill is also complete.
`SCRATCH-APPLE-W8-CUBE-PRUNER-A` tests twelve supplied W8 domains across the
same four BUILD targets. All four truth-containing cubes are retained, but the
exact propagator rejects `0/4` one-bit-corrupted teacher cubes and `0/4`
public-output-derived cubes: `0` conflicts in `9.194796 s` at `56,705,024 B`
peak RSS. This establishes no prune signal on the tested twelve supplied cubes
under the fixed depth-30-plus-switch schedule; it does not quantify every W8
cube constructor, corruption location or carry mechanism.

The orthogonal `SCRATCH-APPLE-CARRY-MOBIUS-A` question is now closed. Its exact
four-corner response over 128 adjacent pairs, four public-SHAKE backgrounds and
four BUILD targets gains `0.000785436` nat/relation and scores `259/512`, but
common mode is better by `0.001407565` mean NLL and target derangement is only
`0.000011027` behind. The fixed carry CountSketch/pair panel therefore does not
promote; no pair, background, bucket or reader sweep follows.

`SCRATCH-PUBLIC-BYTE-MANIFOLD-A` is now closed at its exact gate. Across all 128
held-out BUILD byte questions, primary mean log-rank is `1.437935437` bits/byte
versus `1.612797237` for the exact public order: `-0.174861800` relative
bits/byte, `0/4` positive folds, `0/128` rank-1 bytes and zero recovered bits.
The fixed 36D residual-mask/codec geometry is terminal without a feature,
codec, fill, distance or reader sweep. This directly executes the proposed
F3-to-F2-style candidate-manifold test; its null does not reject every possible
candidate manifold, only this fully specified public residual geometry.

`SCRATCH-FROZEN-SCORE-P8-DOMAIN-A` is now closed at its exact early gate. Both
identity and primary leave all `256/256` cells alive at 512 requested conflicts,
so certified domain gain, recovered bits and keys remain zero. Primary does use
`19.61%` fewer decisions and `37.90%` fewer propagations, but trajectory economy
without UNSAT or SAT is not promoted. No cap, coordinate, seed, rotation or
target sweep follows.

`SCRATCH-P8-CAUSAL-STREAM-A` is also closed at its exact gate. Both persistent
Gray streams leave all `256/256` cells alive, so certified domain gain,
recovered bits and keys remain zero. Persistence reverses rather than compounds
the isolated trajectory economy: primary uses `23.52%` more decisions, `55.50%`
more propagations and `3.89x` the native wall time of identity. This fixed
O1C-0043/P8 score stream is terminal without a cap, schedule, coordinate,
reader, potential or target sweep.

The next reversible question changes the information substrate rather than the
solver adapter. `SCRATCH-PUBLIC-ARX-GRAPH-INVERSE-A` exposes the exact public
ADD/XOR/ROTATE/feed-forward connectivity of eight Full20 blocks to one tied
message-passing operator with shared latent key-word nodes and a bounded O1
coordinate state. Training may use self-generated keys, internal states and
carries as auxiliary labels; deployment receives only counter, nonce and output,
and every held-out key label remains unread until logits freeze. The only
promotion metrics are blind 256-bit compression, byte rank, top-K inclusion or
independent exact verification. A null closes the fixed depth, width, loss and
schedule without a sweep. Page 23 remains fresh and unburned.

That question is now implemented and frozen at source SHA `2f1bf61d…`: eight
Full20 blocks, 5,320 word nodes, 5,248 exact factors, 483 tied
reverse-forward-reverse layers, eight shared latent key words and an 864-byte
O1 fast state. Its deterministic smoke is lifecycle-only. The next action is
one unchanged `1,024/128/256` BUILD science run against a matched per-round
lane-destroyed graph; only its post-freeze key metrics can move the frontier.

That run is now terminal null: both arms select calibration `alpha=0`, leaving
exactly 256.0 bits/key and zero control margin, top-256 hit or verification.
Do not tune the graph student. The next orthogonal question analytically removes
the shared feed-forward key translation from equal key lanes across eight public
blocks using `Y_b-Y_0`, then applies one fixed flat ARX CountSketch/Ridge reader
against a matched raw-output arm. It directly measures key compression, byte and
joint rank rather than representation fit.

The FFQ screen is now implemented and frozen at source `81012985…`, explicit
feature manifest `8162c67d…` and shared CountSketch map `bb5ffe83…`. Static
checks, two deterministic lifecycle smokes and targeted claim review pass. The
next action is one unchanged `2048/256/256` BUILD science run; only its frozen
key compression/ranks or attacker-side verified beam can move the frontier.

That run is terminal null at its exact fingerprint: both FFQ and raw choose
`alpha=0`, giving zero compression, byte/joint margin, top-256 inclusion or
verification. It closes this feature field and readout, not feed-forward
quotients under every future upstream state. The next action applies the new
conditional-reopen rule to the strongest retained positive adapter and one
materially new public evidence source.

O1C-0035 completed the literal native bridge. On the old O1C-0022 posterior,
`0/20` top-65,536 complement beams contain the exact 204-bit complement; MAP
reaches at most `118/204` and the post-reveal oracle beam at most `123/204`.
That closes the old unary field, not factorized completion in general and not
joint completion.

A296, A448, A465 and A469 full256 projections are closed at their tested
representations. O1C-0036 also closes raw eight-block output-only O1 at
`102.5/204`, `-0.393341` bit and `0/128` exact top-65,536 complements. A513/A518B
remain available as exact solver-compilation and joint-geometry mechanisms.
O1C-0037 now supplies the direct exact Full-256 bridge and closes key-phase-only
guidance on the frozen unary field: real O1 is no better than its coordinate-
shuffled control, and one wrong hint is unresolved through 32,768 conflicts.
O1C-0038 measures the corrected decoder ceiling: with 248 oracle-correct,
O1-ordered prefix bits, the unchanged relation recovers the remaining eight bits
and independently verifies the full key in 135,441 us; nine residual bits remain
unresolved through 32,768 conflicts. This is post-reveal mechanism capacity, not
attacker-valid recovery.

O1C-0039 supplies the first attacker-valid relational transfer. A BUILD-frozen
H16 signed clause-contrast field reaches `55.09%` and `56.99%` key-to-internal
relation accuracy on two unseen DEVELOPMENT keys (`397/711`, `55.84%` pooled),
above key-rotated `52.88%` and factor-rotated `49.51%`. The bounded fields occupy
3,512 and 2,288 bytes. This advances the first progress rung, but the present
first-encounter factor decisions recover no Full-256 key and do not extend the
post-reveal residual ceiling beyond eight bits.

O1C-0040 then evaluates the complete candidate-level consequence. Across 4,096
attacker-generated decoys per target, raw primary truth ranks are `1905/4097` and
`2292/4097`; one frozen structural-surprise correction reaches `1078/4097` and
`1461/4097` but loses decisively to key rotation (`107/4097`, `423/4097`). The
transferred occurrence edges therefore describe mostly universal ChaCha geometry,
not a usable target-key objective.

O1C-0041 moves one causal level deeper and retains branch-exclusive proof-chain
identity before signed original-leaf collapse. A BUILD-only rank-product selects
global orientation `-1`; on the two consumed DEVELOPMENT keys the unchanged
complete-candidate objective ranks truth `80/4097` and `998/4097`, geometric
`6.90%`, versus `27.02%` key rotation and `16.26%` factor rotation. This is the
first target-key joint-rank breadcrumb beyond terminal occurrence. It is
retrospective, so the active frontier is exactly one unchanged fresh Full-256
replication before any live solver integration.

O1C-0042 executes that one fresh replication. Primary rank is `1371/4097`
(`33.46%`), narrowly ahead of key rotation `1399/4097` and far ahead of factor
rotation `3385/4097`, but outside the frozen best-quarter gate. The unique-leaf
sum reader is closed without a retry. The next causal level preserves ordered
direct-parent role and candidate-relative clause criticality before leaf collapse;
it must earn consumed-panel joint rank before another fresh target.

O1C-0043 now earns that next rung. A 15-channel BUILD-fitted reader over ordered
RUP parent role and original functional-clause criticality ranks the two consumed
DEVELOPMENT truths `5/4097` and `91/4097` (geometric `0.52%`) versus `38.52%`
for the best endpoint control. Unchanged on the consumed O1C-0042 key it ranks
truth `141/4097` (`3.44%`) versus `3623/4097` key rotation and `3475/4097`
clause rotation. This is a strong consumed joint-rank result, not recovery. The
only authorized efficacy step is one sealed fresh target with the exact field,
reader weights, panel and rotations unchanged.

O1C-0044 confirms that prospective step. With the O1C-0043 reader loaded
byte-for-byte, a sealed fresh Full-256 truth ranks `54/4097` (`1.318%`, z
`+2.325`) versus key rotation `3567/4097` and clause rotation `2972/4097`.
The key opens only after every score hash freezes and independently verifies the
public output. This advances the joint-rank rung, not exact recovery: full
candidate executions were still scored. The active task is now to reuse the same
criticality field inside the existing exact solver and demonstrate less matched
search work or a smaller effective residual domain.

O1C-0045 executes that conversion without refitting. Exact local truth tables
reproduce all 4,097 frozen scores within `1.25e-14` and preserve primary rank
`54/4097`. At 512 conflicts Full-256 remains unresolved. Under an explicit
post-reveal prefix, internal search closes residual width 8 but not 9; primary
closes width 9 in 281 conflicts. Key and clause rotations also close width 9 in
69/129 conflicts, so the local potential family improves completion geometry but
the all-variable greedy scheduler does not preserve the primary reader's
target-specific margin. The active task changes only scheduling: observe every
factor variable, externally decide key variables only, and rerun the identical
consumed boundary before any fresh key or reader change.

O1C-0046 completes that scheduling test. Restricting external decisions to 126
key coordinates cuts primary residual-8/9 work from 152/281 to 43/87 conflicts,
while retaining every internal assignment for conditioning. The matched clause
rotation still wins at 22/46, Full-256 remains unresolved and the exact frontier
stays at nine residual bits. Greedy local marginals are therefore closed in both
all-variable and key-only forms. The active relational task preserves the frozen
global O1C-0044 score and changes only its search unit to bounded key prefixes or
score-aware factor groups before any new reader, budget or fresh target.

O1C-0047 confirms the complete-state side of that hypothesis. On exhaustive
nested post-reveal cubes, truth ranks `1/256`, `5/4096` and `50/65536`; the W16
rotations rank `60592/65536` and `43059/65536`, and only the primary top-256 beam
contains the independently verified key. This is `10.356` bits of local search
compression with 240 truth bits fixed, not attacker-valid Full-256 recovery. The
first soft reversible pairwise key-group/max-envelope conversion is now complete
as O1C-0048. Full-256 remains unresolved, and the frozen global all-arm gate
fails because internal search stops at width 8 while primary and both rotations
reach width 9. Nevertheless primary is fastest at both measured widths: 75
conflicts at W8 versus 217/195/89 and 155 at W9 versus internal UNKNOWN/331/167.
This is a consumed specificity breadcrumb, not a promoted recovery result. Close
the exact disjoint-pair adapter rather than tuning it.

The isolated bias-free Apple track independently tested a public Full-256
fixed-point/output-fitness view on 32 deterministic targets. Its AUC `0.50572`,
`-0.484` gained key bits and zero recoveries close that local-fitness direction;
it does not alter the positive complete-state criticality path. Its second,
genuinely different carry-quotient view also closes cleanly: independently free
non-LSB carries span all 512 output equations and leave exact key rank zero on
8/8 Full-256 targets. APPLE-VIEW-0003 then restores the real carry recurrence
uniformly by bit depth. Depths 0..30 determine zero final output bits and reject
0/32 wrong Full256 probes; depth 31 is the complete exact cipher. Future carry
work must preserve correlations or propagate from both ends; it must not repeat
independent-carry elimination or forward-only bit-depth truncation.

The active conversion now uses O1/O1-O where it is architecturally justified:
learn bounded group credit online from attacker-visible propagation, conflict and
backtrack outcomes while retaining O1C-0048's static arms as frozen baselines.
The next mechanism must preserve the primary-over-rotation specificity seen at
W8/W9 and improve absolute work or frontier. Its pairwise comparator gate is
frozen prospectively; O1C-0048 is not retroactively promoted.

All writes stay inside this repository. Sibling projects remain read-only and no
competing heavy job starts without a resource check.
