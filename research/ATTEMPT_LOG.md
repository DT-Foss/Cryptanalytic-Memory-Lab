# Append-Only Attempt Log

Never rewrite historical attempt entries. Corrections are appended as new notes.

## O1C-0000 — Integration-instrument baseline

- **Recorded:** 2026-07-15T12:05:14+02:00
- **Source commit:** `5bb39913bec2712ce1348bc5b9667b6d5798326b`
- **Claim level:** `INSTRUMENT`
- **Hypothesis:** O1 bounded memory, O1-O typed adaptive control and the exact
  recovery backend can share a deterministic, provenance-safe integration seam.
- **Outcome:** Supported at harness level. The lab has deterministic memory and
  evidence baselines, a legal typed chain, a bounded TargetModel, a real O1-O replay
  and a 570-member verified publication source.
- **Controls:** under-capacity CountSketch, full-context ceiling, no-signal stream,
  perfectly correlated stream, post-reveal flow rejection.
- **Cost:** five synthetic seeds; 42 unit tests; no external GPU or active-run work.
- **Limitation:** no real cipher-derived bit evidence has entered the O1 state.
- **Breadcrumb:** Stage 3 is the first unresolved gate; use manifest-pinned
  pre-result artifacts and attacker-computable features before building more memory
  mechanisms.
- **Artifacts:** `runs/quick.json`, `runs/o1o-2026-02-18-replay.json`,
  `runs/fullround-source-verification.json`.
- **Next action:** `O1C-0001` Stage-3 dataset selection and ingestion.

## O1C-0001 — Manifest-pinned Stage-3 ingestion

- **Recorded:** 2026-07-15T12:25:29+02:00
- **Source commit:** `d897c531a7b065117eeefadfb95b067f38f5370a`
- **Claim level:** `SMOKE`
- **Hypothesis:** the A296/A297 publication artifacts can form a complete
  target-blind solver-trajectory dataset without reading result labels.
- **Outcome:** supported. Twelve episodes yielded 3,072 cells, 12,288 model-free
  UNKNOWN stages and 57 deterministic features per cell. All 24 selected members
  matched the source manifest; the adapter read zero post-reveal members.
- **Controls:** bounded zstd decode; compressed/raw bytes and hashes; exact cell and
  horizon coverage; clear watchdogs; empty model bits; hard progress/result denylist.
- **Cost:** 0.360 wall seconds, zero solver calls, zero GPU seconds.
- **Artifact:** `runs/20260715_122529_O1C-0001_stage3-a296-a297-ingest/`;
  capsule manifest `376e3b27f107d132421e29c2669f468a57c8417924928ce41badadf14d3dd05f`.
- **Next action:** fit and freeze real target-blind readers with physically separate
  label access.

## O1C-0002 — Frozen retrospective reader tournament

- **Recorded:** 2026-07-15T12:32:36+02:00
- **Source commit:** `5f456c616b50458cba97a0201d636b5fdb743d32`
- **Claim level:** `RETROSPECTIVE`
- **Hypothesis:** one of 119 TRAIN-only readers will retain its validation advantage
  on the disjoint A296 holdout and W32 transfer panel.
- **Frozen plan:** `feature.rank.047.+1`, the positive midrank of
  `h8.search_propagations`; plan SHA-256
  `ae2bda0e6a337b5396cbbab2e72108c38f67543b137f2e266a4f3943d7d7a587`.
- **Outcome:** gate failed. Validation mean gain was 3.348 bits; A296 holdout was
  0.801 bits and W32 transfer 1.104 bits. The reader lost to numeric and published
  controls on A296 and to numeric/public-hash on W32.
- **Multiplicity control:** exact enumeration of all 65,536 two-label pairs across
  the complete 119-reader selection procedure gave familywise `p=0.664139`.
- **Leakage boundary:** complete holdout and baseline orders were persisted before
  any holdout broker call; `holdout_labels_read_before_freeze=0`.
- **Cost:** 4.573 wall seconds, zero solver calls, zero GPU seconds.
- **Breadcrumb:** the end-horizon propagation channel is a component, not a stable
  reader. Move to independently fixed temporal profiles, XOR-neighbor geometry and
  Laplacian/spectral binding; do not resweep this single channel.
- **Artifact:** `runs/20260715_123236_O1C-0002_retrospective-reader-tournament/`;
  capsule manifest `b4a242708ae30481deed5346df519bb5123c7601fa6c58b6c06bd514be314ff9`.
- **Next action:** `O1C-0003` curate and pin the Direct12 dependency snapshot, then
  reproduce the 532-feature and frozen-pair hashes before new selection.

## O1C-0003 — Immutable Direct12 source snapshot

- **Recorded:** 2026-07-15T12:37:34+02:00
- **Source commit:** `be3e8c5`
- **Claim level:** `SMOKE`
- **Hypothesis:** the minimal A272/A342/A348/A349 dependency set can be copied into
  a lab-owned immutable source without reading recovery progress or outcomes.
- **Outcome:** supported. All 71 ledger members and 9,882,690 bytes verified and
  copied; every member is bound by both the source ledger and capsule manifest.
- **Provenance correction:** these members came from dirty `arx-carry-leak` HEAD
  `97fa868b…`; the clean Fullround manifest is explicitly not claimed.
- **Boundary:** zero denied members read; zero sibling writes/imports/execution.
- **Cost:** 0.069 wall seconds; zero solver calls and zero GPU seconds.
- **Artifact:** `runs/20260715_123734_O1C-0003_direct12-source-snapshot/`; capsule
  manifest `d7dcb2b2c3f39d866c7820dbc7423ce55b4d5c9df6634d5a00126a954a0a065d`.
- **Next action:** independently reconstruct the feature geometry and commitments.

## O1C-0004 — Independent Direct12 532-reader reproduction

- **Recorded:** 2026-07-15T13:00:47+02:00
- **Source commit:** `bfd5d9b2514375943ed955fee21f25662f5dbb07`
- **Claim level:** `VALIDATION`
- **Hypothesis:** a lab-owned implementation can exactly reproduce the 133→532
  temporal/XOR transform, A342 pair score and frozen A348/A349 orders from O1C-0003.
- **Outcome:** supported. The model (`b096c086…`), both feature-name hashes, A348
  raw/slice-z score and order hashes, A349 score/order and contextual commitment all
  match exactly. Dataset hash: `6d645aa7…`; reader contract: `a972842a…`.
- **Lifecycle:** both full orders were persisted with zero labels read; only then was
  A348 calibration truth opened (rank 298, 3.780831 bits). A349 truth is unavailable.
- **Cost:** 5.986 wall seconds; 52 shards, 13,312 cells and 53,248 precomputed solver
  stages; zero new solver calls and zero GPU seconds.
- **Artifact:** `runs/20260715_130047_O1C-0004_direct12-532-reproduction/`; capsule
  manifest `ac3333606e0aaf47dc519553c0e9407fc8ab67dba5319ed340eac579cb25c7bf`.
- **Next action:** `O1C-0005` bounded spectral/multi-slot/Bit-Vault state tournament.

## O1C-0005 — Receipt-bound bounded spectral memory tournament

- **Recorded:** 2026-07-15T13:54:34+02:00
- **Source commit:** `a1ebe8a01bcfc1369b413e53c2e15ab4be043cb5`
- **Claim level:** `VALIDATION`
- **Hypothesis:** distributed multi-target spectral support and dense low-precision
  O1 registers preserve the verified Direct12 order more transferably than sparse
  modes learned from one calibration field; O1-O can freeze the smallest arm that
  crosses predeclared A348 fidelity, state, work and clip gates.
- **Frozen O1-O choice:** `quantized-bit-vault-4bit-h1.25`; selection SHA-256
  `5aaf243457850fbc1435cad8ff257da4eaf6a9b3ec983042f46dde690c1a5983`;
  future-template SHA-256
  `245ecb1c1ae8ec90c9feca6466ba007034635b1e737d607979f3ba237682b9d7`.
- **Calibration evidence:** A348 Spearman `0.9904664476`, Kendall `0.9120328239`,
  top-32 overlap `0.75`, top-128 `0.796875`, zero clips, 6,668 serialized online
  bytes and 128 static scale bytes. The template retains 16 scales, not the 4,096
  A348 scores.
- **Target-blind transfer:** A349 Spearman `0.9901983485`, top-32 overlap `0.71875`;
  frozen order SHA-256
  `879d31ef67ae955951dba84fd27d7e8d9cfa9a08e51c8a518d3ff44c0b5e5e7e`.
- **Mechanism comparison:** at total K=2,048, A272-distributed multi-slot support
  reached `0.8714770054`, low-degree `0.4942562890`, best of three deterministic
  candidate-ID random controls `0.7169227600`, and global single-A348 energy support
  `0.7972250917`.
- **Lifecycle:** the O1-O future template received a hash-bound persistence receipt
  before the A349 score member entered the experiment reader. All 86 complete A349
  orders then received an exact artifact-map receipt before the A348 truth API was
  opened. A272 truths read: 0; A348 truth labels: 1 post-freeze; A349 labels: 0.
- **Cost:** 38.521 wall seconds; 72 calibration and 72 deployment arms; 14 explicit
  dictionary controls; 311,689,216 declared stream-update accumulations; 2,723,840
  A272 feature values; 2,801,664 reconstruction FWHT butterflies; zero new solver
  calls and zero GPU seconds.
- **Controls:** global low-degree and deterministic random masks, full float banks,
  invalid direct dictionaries, exact hash-bound stream coverage, monotone
  `INTERNAL_TRAIN`/`CONTROL` provenance, staged score-member access and receipt-only
  persistence gates.
- **Limitation:** A349 target/outcome/progress remained unavailable, but A349
  target-blind field fidelity had been inspected during mechanism development. This
  is mechanistic validation, not a fresh architecture-generalization or exact
  recovery claim. The 4,080-register dense bank is full rank, not sublinear capacity.
- **Breadcrumb:** sparse coefficient selection is the wrong compression axis here;
  preserve the distributed basis and compress its precision. Carry the exact
  16-scale template unchanged to a new, untouched field.
- **Artifact:** `runs/20260715_135434_O1C-0005_bounded-spectral-memory-tournament/`;
  capsule manifest `de67260cf44556a3fa48ef2b6daa1b738cf40b392739c6a05d835cbcdb1ab103`;
  deterministic report `cf930a4f206423bbbd6072b90343c5955c56110d9640a36b12c7f639ad1723b8`.
- **Next action:** `O1C-0006` precommit a fresh lab-owned Direct12 field, apply this
  frozen template without refitting, persist the complete order and run equal-work
  exact recovery plus independent full-round confirmation.

## O1C-0006 — Corrected-codec adaptive-DC validation ceiling

- **Recorded:** 2026-07-15T15:45:53+02:00
- **Source commit:** `f3e627490bd046618ce1e550cb7cbce9d02bf140`
- **Claim level:** `VALIDATION`
- **Hypothesis:** the corrected W46 Direct12 codec can reproduce A355/A356 exactly,
  and a frozen DC-complete bounded register bank can emit high-fidelity complete
  orders under an 8,192-byte maximum serialized-logical-state budget.
- **Lifecycle:** O1C-0006 was reserved before its only outcome-bearing replay. A
  crash would have consumed the attempt and finalized it as stopped; no optional
  retry was available. Fresh challenges generated: 0.
- **Exact reproduction:** A355 field `de420a7e…`, order `516e32fd…`; A356 field
  `ac29c51b…`, order `436082dc…`. Both stored orders independently decode to exact
  permutations of cells 0–4095.
- **Selected arm:** `adaptive-dc-6bit-h1`; 7,716 online bytes, 8,014 maximum
  serialized logical mechanism bytes, zero clips. A355/A356 worst metrics:
  Spearman `0.9992243507`, Kendall `0.9764258528`, top-8 `1.0`, top-32 `0.96875`,
  top-128 `0.9453125`.
- **Matched baseline:** a conservative direct 6-bit table uses 3,918 maximum
  serialized logical bytes and produces the identical quantized order on both
  fields. The spectral ceiling is therefore `2.045431×` larger.
- **Claim boundary:** 4,096 spectral degrees of freedom over a 4,096-cell domain
  make the transform information-equivalent to the direct table. No compression,
  domain-independent capacity, fresh generalization, recovery or SOTA claim.
- **Artifacts:** 24/24 complete orders; 61 pinned sibling members plus three local
  immutable anchors; 141/141 manifest entries independently verified; zero sibling
  writes and zero active progress/outcome reads.
- **Cost:** 7.347 wall seconds; nine adaptive arms, 147,456 field reads, zero new
  solver calls and zero GPU seconds.
- **Artifact:** `runs/20260715_154553_O1C-0006_corrected-codec-adaptive-dc-bridge/`;
  capsule manifest `720bc88834e5ae2959ac960d4f5fe2ca1c8845283b0d32273c6ca2cfea34fdc6`;
  report `64ace20f8798da49e6108352ea0c95459afb2a955439148cea8f357d643b870b`;
  order set `964dd87ddf6cf506d9399ff6f1fb16245617bcec8f3ab66484031d79f9cd41e8`.
- **Breadcrumb:** stop compressing the dense final scalar field with full-rank
  transforms. Move upstream to bit/carry/round/solver evidence and require a genuine
  non-dictionary successor below 3,918 bytes before generating a fresh challenge.

## O1C-0007 — Upstream solver-evidence Bit-Vault freeze

- **Recorded:** 2026-07-15T17:45:37+02:00
- **Source commit:** `cf7ef298caf80006ae3470240d509c661221b150`
- **Claim level:** `RETROSPECTIVE`
- **Hypothesis:** low-degree projections of upstream solver-event evidence can
  populate a genuine compact O1 state and yield a useful complete candidate order
  without retaining candidate rows, evidence rows or a KV store.
- **Lifecycle:** all 672 A355 orders were persisted before the single A355 target
  read. The exact 152-view target-blind selection procedure was then replayed for
  every possible label. The selected decoder and A356 state/order were persisted
  before any A356 target or outcome read. The finalized attempt cannot be replayed.
- **Selected decoder:**
  `search_propagations__h1__signed-log1p__degree1__negative`; selected-spec SHA-256
  `4c78e10edf21504085e6bf3efc21ef03e50fe6abfb0993556b8fb6f0531d6694`.
- **Compact state:** 12 implicit unary Walsh registers; 266-byte conservative
  maximum logical mechanism state; 162-byte frozen A355/A356 binaries; zero
  candidate/evidence rows and zero external index growth.
- **Retrospective efficacy:** A355 rank `73`, raw gain `5.810175441119982` bits;
  exact favorable-label count `2431/4096`, hence conditional
  `p=0.593505859375`. The efficacy gate failed and no statistical SOTA is claimed.
- **Prospective artifact:** target-/outcome-blind transductive A356 order SHA-256
  `0a6e32430a97c968c3a831ef23c58eaacaaf411fcc9f44e59661f62efa764159`.
  A356 is not source-unseen and therefore is not the fresh test.
- **Controls:** 14 channels, four horizons, three transforms, two supports and two
  orientations; 448/672 views structurally streamable, 152/448 eligible after the
  target-blind tie gate. Best nonstreamable post-hoc rank was 23; best tied
  streamable control rank was 26 with 3,328 collision excess. Neither is promoted.
- **Boundary:** the 266-byte state and O1C-0006's 3,918-byte table encode different
  fields and fidelity targets, so their sizes do not prove matched-information
  compression dominance. The accumulator consumed a materialized canonical field;
  source-event-to-state streaming remains unproven.
- **Source and cost:** 34 allowed members opened and copied from immutable O1C-0006
  source capsule `720bc888…`, totaling 2,942,292 bytes; zero sibling reads/writes,
  zero active progress or outcome reads, zero fresh challenges, zero new solver/GPU
  work; elapsed `10.798910` seconds.
- **Artifact:**
  `runs/20260715_174537_O1C-0007_upstream-solver-evidence-bit-vault-freeze/`;
  capsule manifest `2900adafb938ba470ae595b21895a0035a77621a667e04abacf1fd8d5654f3c1`;
  report artifact `868f339b22e6b1bddbde944dffcebd22ad8f94287b829cd65d85670d4de2dec5`;
  internal report commitment `c371ce0b100684b518c1e9094547f2acdb869c3a9aac660408058acc48ccdfe7`;
  panel blob `2ed242ba8582798cd23618be18a230cecabe27c9aed2546f5a88814117f86949`;
  future-template artifact `836d6f0b01a7b86d50b0b5f81eaaaef1df235dfa45804b2a5ccc2a18d24775fd`.
- **Breadcrumb:** preserve the compact mechanism and the negative calibration;
  never resweep A355. The originally proposed narrow W46 O1C-0008 is superseded by
  the full-256 Living Inverse; the decoder remains a matched unary arm.

## 2026-07-17 — W52 read-only intake and full-256 target pivot (non-attempt)

- **Recorded:** 2026-07-17T02:44:45+02:00
- **Mutation boundary:** `arx-carry-leak` was inspected read-only; no project script
  executed and no sibling file changed.  This entry records architecture intake,
  not an outcome-bearing O1C experiment.
- **Resource state:** 16 GiB physical RAM, 47% system-wide free memory, zero
  throttled pages; observed active solver engines used roughly 13 MiB RSS each.
  Local work remains light while that queue is active.
- **New evidence:** A447/A448 proof ancestry transfers across all eight held blocks;
  A449 transfers the operator target-label-blind to W52.  Wavelengths 64/96/65 are
  complementary; A465's cubic PoE and A469's positive bucket-local correction form
  the strongest reusable composition.
- **Target decision:** all 256 ChaCha20 key bits are unknown from experiment one.
  Attack inputs are public counter/nonce/output plus self-generated candidate
  traces.  Target internal traces are teacher-only.
- **Superseded action:** do not generate a fresh W46 target merely to exercise the
  frozen O1C-0007 decoder and do not scale a residual-width ladder through W52.
- **New O1C-0008:** implement the full-256 attacker/teacher type boundary, traced
  relation generator, structured-to-uniform contrast stream and complete progress
  metrics before training the first Living Inverse reader.
- **Artifacts:** `docs/O1_256_LIVING_INVERSE.md` and
  `research/W52_TRANSFER_20260717.md`.

## O1C-0008 — Full-256 Living Inverse foundation

- **Recorded:** 2026-07-17T03:11:14+02:00
- **Source commit:** `826149ded68f0c9afbdd7a1c4f9ea90235f1ef56`
- **Claim level:** `SMOKE`
- **Hypothesis:** the full-256 public-output attacker type, physically separate
  teacher labels, exact traced ChaCha20 contrasts and non-recovery progress vector
  can be made executable without sibling or accelerator use.
- **Result:** all gates passed.  Six proposal families generated 72 deployment
  contrasts over four build and two development targets.  Every target has 256
  unknown key bits and one standard full-round block.  The attacker feature vector
  has 2,576 values and contains candidate round/carry summaries but zero target
  trace fields.
- **Metric harness:** uniform posterior NLL exactly `256.0` bits; one-million-decoy
  rank path completed; `0.99` truth oracle NLL `3.7118898419494637` bits, exact mode,
  block ranks one, full-key decoy rank one and exact key in the 65,536 beam.
- **Controls:** public output flip Hamming one; wrong nonce Hamming one while output
  bytes remain fixed; shuffled-key control registered for the trained reader.
- **Boundary:** this is an executable attacker/data/measurement result, not evidence
  of inversion.  No learned posterior, entropy gain or SOTA claim exists yet.
- **Resources:** `0.996414` wall seconds; 78 logical unique ChaCha blocks; CPU only;
  zero MPS/GPU, sibling reads/writes and fresh target generation/reveal.
- **Artifact:**
  `runs/20260717_031113_O1C-0008_full256-living-inverse-foundation/`;
  capsule manifest
  `50cd1dcd83034d69aafd2e7890d62b9f2c25b6e65c5a929d3119027a71105449`;
  deterministic result
  `14bfa1dd9e4593cac223a779562ff8b591bf88c485486814be62e6f73baa79a2`.
- **Next action:** O1C-0009 trains matched output-only, candidate-relative and
  teacher-distilled full-256 readers and measures uniform development-key NLL plus
  all controls before any sealed target is generated.

## O1C-0009 — Sealed full-256 output-only readers

- **Recorded:** 2026-07-17T04:16:16+02:00
- **Source commit:** `f718e78cf63ee457298288cc80e192b9bc110228`
- **Claim level:** `VALIDATION` negative
- **Lifecycle:** 512 known TRAIN and 64 known CAL keys were created first. Four
  models, scales, primary arm, proposal policy and familywise bit selections were
  persisted while DEV entropy and labels were absent. Only then were 128 unique
  broker-random targets published. All factual/control `128 x 256` posteriors were
  stored in prediction blob
  `8431b3c19a697ce0d48e66d29b199ec6d199670870d40231564c9516e3c34ad2`
  before any reveal; all reveal receipts bind that blob.
- **Declared result:** CAL selected `direct`, but scale zero for direct, relative,
  distilled and shuffled-key control. DEV mean NLL `256.0`, compression `0.0`, zero
  CAL-selected/familywise transferable bits and no exact beam key. Scientific gate
  failed; no inverse or SOTA claim is made.
- **Integrity:** capsule verification 25/25; 128/128 commitments open; every key
  exactly recomputes its standard twenty-round public block; target trace fields in
  deployment `0`; live accumulator bound `2,056` bytes.
- **Resources:** `6.923216` CPU seconds, `182.90625` MiB peak RSS, CPU only, zero
  MPS/GPU and zero sibling reads/writes.
- **Post-reveal breadcrumb, not claim:** continuous signed scale fit on CAL alone
  selects direct scale `-0.03860970720667151`, CAL NLL `255.98475392461603` and
  revealed DEV NLL `255.97684081564623`, i.e. `0.02315918435379` bit compression.
  Across 128 targets SD is `0.19993730517725` bit; the CAL-selected top-16
  coordinates do not transfer (`49.7559%` oriented DEV accuracy), and relative/
  distilled signed scales worsen DEV. This isolates a global sign breadcrumb, not
  stable bits.
- **Artifact:**
  `runs/20260717_040741_O1C-0009_full256-output-only-reader-v1/`; manifest
  `f31d7672921dc0c2ec684cf8c5247a3ff2386fbea316c2eab98072cd22fb29d2`;
  internal result
  `40276d71516d4d150b02cc8235c08d00fb8ceb28daf64d1316826b38fd094bf9`.
- **Next action:** freeze the exact direct model/negative scale for a larger new
  sealed replication, then replace end-output regression with paired public-CNF
  solver/proof evidence regardless of outcome.

## O1C-0010 — Prospective signed-direct full-256 replication

- **Recorded:** 2026-07-17T04:52:16+02:00
- **Source commit:** `1d061c2661a3d93c9fe82c8df828b328b04cd23a`
- **Claim level:** `VALIDATION` negative
- **Hypothesis:** the post-reveal O1C-0009 direct-reader orientation at signed
  scale `-0.03860970720667151` transfers without any refit to new uniform
  full-width keys.
- **Lifecycle:** exact O1C-0009 direct/shuffled model bytes, both scales, six arm
  names and every gate were copied, hash-bound and persisted before target
  entropy. Only then were 2,048 unique OS-random targets published. All six
  `2048 x 256` float64 posterior matrices (`25,165,824` bytes) were persisted in
  blob `4643e0e849178014ede98e355037829158ca2eadc9b404671a8f64d6904e2dee`
  before the first reveal. The run cannot be replayed.
- **Declared result:** direct mean NLL `256.01908846250825`, compression
  `-0.019088462508241047` bit, target SE `0.004510444449122523`, conditional
  uniform/Rademacher reference `z=-0.9460815985078296`. The three-SE target lower
  bound was `-0.03261979585560862` bit.
- **Matched controls:** direct-minus-shuffled compression `-0.017541123410184392`
  bit (`z=-0.909288`); direct-minus-output-permutation `+0.0009622424228086879`
  bit (`z=0.190158`); output-flip delta `-0.00037314`; wrong-nonce delta
  `+0.00017779`. Only the algebraically expected reverse-polarity-negative
  checksum passed; every efficacy gate failed.
- **Bit boundary:** mean mode accuracy `49.9599457%`, mean correct bits
  `127.89746`; the strongest post-reveal coordinate gains are about `0.00055`
  bit each and are unselected diagnostics. O1C-0009 exploratory bits 82/218/240
  give `+0.000184`, `+0.0000395`, and `-0.0000891` bit respectively, so there is
  no stable coordinate breadcrumb.
- **Integrity:** capsule verification 23/23; 2,048/2,048 commitments open; every
  key exactly recomputes the standard twenty-round block; target trace fields `0`,
  model refits `0`, sibling/MPS/GPU calls `0`.
- **Resources:** `2.424391` CPU seconds, `201.96875` MiB peak through outcome
  persistence, `245.390625` MiB end-to-end process peak under the 256 MiB limit.
- **Artifact:**
  `runs/20260717_045214_O1C-0010_full256-signed-direct-replication-v1/`; manifest
  `a87b7a9fb799d667e9d2e670f759ca4f389aac2be9cb932c3f308ab669f4ab7c`;
  internal result
  `76069cf7e25e194feee027d4e4a1e2cca0fed47ae4ec84fbaa9ff966845e3bc9`;
  protocol `75d90a63501ca4c6671170b7b9ffb039f2c6e713279b63a2073f26d15d20e419`.
- **Conclusion:** the O1C-0009 `+0.023159`-bit signed observation was finite-panel
  selection noise. Close raw full-round end-output regression, preserve the exact
  negative as a sentinel, and move O1C-0011 upstream to paired public-CNF
  conflict/propagation/proof events.

## O1C-0011 — Full-256 public CNF and causal bit map

- **Recorded:** 2026-07-17T05:41:38+02:00
- **Source commit:** `b9f514a33386066706d1b023cc97487595ed63c4`
- **Claim level:** `VALIDATION` infrastructure
- **Hypothesis:** the complete RFC 8439 twenty-round ChaCha20 block relation can be
  compiled at full 256-bit key width with only public counter/nonce/output units,
  symmetric assumption polarity and stable bit-level carry/clause ancestry for a
  later O1 evidence stream.
- **Exact relation:** key variables `1..256`, counter `257..288`, nonce `289..384`,
  output `385..896`, internal variables from `897`; `32,128` total variables and
  `187,370` template clauses.  The map contains `656` round/feed-forward operators
  and 32 exact LSB-first bit ranges per operator with explicit sum, carry or XOR
  variables and one-based inclusive clause ranges.
- **Attacker instance:** exactly `640` public unit clauses and zero key units,
  producing `188,010` clauses.  Persisted bit-173 assumption-0 and assumption-1
  instances reuse identical public evidence and differ only in the final opposite
  key literal.
- **Self-tests:** independent double compile is byte-identical; RFC fixed-key
  instance SAT; the same key with one output bit flipped UNSAT; a second unrelated
  deterministic 256-bit key/counter/nonce vector SAT.  Semantic-map reconstruction,
  exact instance-body hashing and every report/unit digest verify.
- **Boundary:** no unknown-key inversion, entropy reduction or cryptanalytic SOTA
  signal is claimed.  O1C-0011 validates the upstream relation and address space on
  which O1C-0012 can measure paired solver-event orientation.
- **Resources:** `8.692029` CPU seconds; `163.59375` MiB outcome peak and
  `204.046875` MiB end-to-end process peak; `25,414,624` peak temporary bytes;
  `21,069,379` persistent CNF bytes; three bounded CPU solver calls; zero fresh
  random targets, sibling reads/writes, MPS or GPU calls.
- **Artifact:**
  `runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1/`; manifest
  `b7a07e6461805946897adbfb90da9e9f55ff1074e9aa1343f602eecb0645b7b4`;
  internal result
  `6c4fd7becd5307d60b30e16ea1fae8d3f4739b06c888204d638950c94b53adfe`;
  template `c293d36cab270b28ab2e89c073227fd50b75a6b357b9994d27c3acf7c01a0d52`;
  causal map `13c0dd32b1c0eec0b9b95e9c7c0f2a8390b8be6f98bd59e3b7d021c23762bfaf`.
- **Next action:** O1C-0012 uses the immutable relation through an incremental
  paired-assumption sensor and streams equal-work propagation, conflict, decision
  and proof-ancestry deltas into the bounded coordinate-bound O1 state.

## O1C-0012 — Full-256 paired causal sensor and bounded O1 state

- **Recorded:** 2026-07-17T06:53:37+02:00
- **Source commit:** `08535f94ae3c1de17f3622aa032b945233b0ee92`
- **Claim level:** `TEST` mechanism; no inverse-signal claim
- **Hypothesis:** one immutable public-only full-round relation can support both
  assumptions for every one of 256 unknown key coordinates, expose complete
  proof-ancestry prefixes at three short conflict horizons, and stream them into a
  nonzero unary-plus-ARX-interaction-plus-holographic state below 18,000 bytes.
- **Sensor:** CaDiCaL 3.0.0 loads the 32,128-variable/188,010-clause public instance
  once, records 667 public baseline proof events, then runs 512 fresh POSIX-fork COW
  branches.  All 256 bits and both polarities are covered.  The three horizons
  `64/96/65` yield 1,536 complete closed proof prefixes; 1,472 end exactly at the
  cutoff event.  The remaining explicit event gap has maximum 4 and mean
  0.1080729167; final conflict overshoot is billed and excluded.
- **Living state:** 768 unary cells, 256 evidence masses, 2,048 directed ARX-local
  interaction cells, four by 128 complex holographic channels, 256 probe counters
  and 64 family statistics serialize to exactly 17,408 bytes.  The state retains
  zero transcripts and zero candidate keys.  Every signed component negates under
  assumption swap while unsigned mass/counts remain invariant.
- **Mechanism result:** all sensor, provenance, determinism, state, resource and
  attacker-boundary gates pass.  State commitment
  `aea9d4c0bd88d2c8480fb51b98d5524bc8c6fc319dd612c9dc345aa03035b664`;
  stream commitment
  `b52bf4cce10f69672077f4b6b0d8496cfe0c633aac5ae0ce43502d2e9d5b26b1`.
- **Known-key diagnostic:** after state freeze only, the configured RFC key exactly
  recomputes the public output.  The imported A465 `(7,1,4)` mixture plus local
  correction predicts 119/256 bits, Hamming distance 137, NLL 342.7799900847,
  compression -86.7799900847 bits, 0 correct bytes/16-bit blocks and rank 999,898
  among one million decoys.  Raw horizon counts are 119/139/112 for 64/96/65.
  This is a negative single-key breadcrumb, not cross-key evidence.
- **Resources:** 58.031723 CPU seconds, 49.199165 wall seconds, 514 native branches,
  317.28125 MiB conservative process-group peak, 554,653 persistent bytes; zero
  fresh targets, sibling reads/writes, MPS or GPU calls.
- **Verification:** capsule 16/16; repeat invocation returns
  `already-finalized-no-replay`; full CPU suite 257 passed/8 skipped and targeted
  Ruff passes.
- **Artifact:**
  `runs/20260717_065248_O1C-0012_full256-paired-causal-sensor-v1/`; manifest
  `a28acc299d2ed42b7f4eba14e653cd8d0c3f09347658fcb65d49936e0a255556`;
  internal result
  `33184e9245f4e31e56f16c9f8cfaa21e18849279058b278959cdb2c8acc54bd7`.
- **Conclusion:** preserve the full causal stream and discard the uncalibrated W52
  readout, not the mechanism.  O1C-0013 must learn orientation/horizon mixing on
  multiple known full-256 keys, freeze it, then attack a new sealed output-only
  target without inspecting O1C-0012's opened key again.

## O1C-0013 — Multi-key causal calibration and sealed full-256 attack

- **Recorded:** 2026-07-17T07:55:37+02:00
- **Source commit:** `a99206baabeb4ae21cf07f909186db9f25354d6e`
- **Claim level:** `TEST` prospective signal; independent replication required
- **Hypothesis:** shared signed orientation learned only from multiple known
  full-256 paired-proof fields can turn the O1C-0012 causal state into a portable
  output-only key posterior with lower sealed NLL than uniform and a frozen
  shuffled-key reader.
- **Lifecycle:** four BUILD states and two disjoint CAL states were persisted before
  their labels were opened. CAL selected `horizon_1`, ridge `0.001`, temperature
  `0.5` and logit scale `1.0`. Primary and shuffled readers, all control transforms
  and split receipts were frozen before exactly two `os.urandom` target calls.
  The persisted primary reader was deserialized for inference; every factual and
  control posterior was persisted before either target reveal.
- **Known splits:** BUILD gives 520/1,024 bits and `+0.094509` bit/key. CAL gives
  269/512 and `+0.571530`; shuffled CAL gives 253/512 and `-2.982440` bit/key.
- **Sealed result:** 259/512 bits, mean NLL `255.9110784812`, compression
  `+0.0889215188` bit/key. Individual targets give 133/256 with `-0.1867018020`
  bit and 126/256 with `+0.3645448397` bit. The frozen shuffled reader gives
  239/512 and `-3.2173322436` bit/key, so the aggregate factual margin is
  `+3.3062537624` bit/key.
- **Ranks and recovery:** million-decoy ranks `580,519` and `194,708`; zero exact
  keys, zero correctly predicted bytes and zero correctly predicted 16-bit blocks.
  Factorized value ranks over 64 bytes have best `2`, mean `130.5`, five top-16;
  over 32 words best `99`, mean `33,307.28125`.
- **Controls:** on the sealed anchor key, output-bit flip compression
  `-0.2729867102`, wrong nonce `-0.1673760755`, and output-byte rotation
  `-0.0406180758`. Exact assumption-swap complement, public recomputation, reader
  reload, pre-reveal persistence and all containment gates pass.
- **State and resources:** `58,368` live target bytes (`17,408` causal + `39,936`
  bounded feature bank + `1,024` logits); `281,764` static primary reader bytes;
  zero retained candidate keys/transcripts. `392.187980` billed CPU seconds,
  `314.384032` wall seconds, `5,632` billed native branches, `321.90625` MiB
  conservative group peak and `2,479,016` persistent bytes; zero sibling reads/
  writes, MPS or GPU calls.
- **Verification:** capsule 63/63; result
  `a70610d3d589e97048c6045747c0821e5669c5dc89e420df79b0fca43476d4cd`;
  sealed evaluation
  `11d3cdfffb6cb078f7d8a54e56ff827d3c9a4237df32632274c2176e7e5efa38`;
  primary reader
  `796e79ec932b990a59ecbc34216c4878b9279bae3bb136fe0832e580bcb2e9f8`.
- **Conclusion:** this is the first positive prospective causal-reader breadcrumb,
  but two targets cannot distinguish portable entropy removal from panel variance.
  O1C-0014 must reload the exact primary and shuffled reader bytes, prohibit all
  refitting/selection, and attack eight new sealed keys under the same public-only
  relation before changing the sensor.
- **Artifact:**
  `runs/20260717_075537_O1C-0013_full256-multikey-causal-calibration-v1/`; manifest
  `a0d4df5c01f7de3c65a429f9589e46d784f802bc1f8e0aa90dffb011be46922c`.

## O1C-0014 — Exact frozen-reader blind replication

- **Recorded:** 2026-07-17T08:48:47+02:00
- **Source commit:** `527d5c273403f07e03241243a38e0b5375c4d745`
- **Claim level:** `VALIDATION` negative; positive aggregate breadcrumb retained
- **Hypothesis:** the exact O1C-0013 h96 reader removes reproducible code length
  from eight independent standard twenty-round ChaCha20 keys with all 256 bits
  unknown and only public counter, nonce and output visible.
- **Lifecycle:** source capsule and both reader binaries were hash-pinned; primary
  and shuffled readers reserialized byte-identically. Protocol artifacts were
  persisted before exactly eight `os.urandom` key calls. All eight factual and all
  three control predictions were persisted before the first reveal. Reader fits,
  selections and hyperparameter changes were zero.
- **Sealed result:** primary `1053/2048` bits, NLL `255.7662158570` bit/key and
  compression `+0.2337841430` bit/key. Conditional-uniform reference `z=1.819365`
  (`p≈0.034428`). Shuffled compression `-1.2909810442`; primary margin
  `+1.5247651872` bit/key, paired `z=0.838026`.
- **Robustness:** target compressions are `-0.182409`, `+0.502634`, `+0.827483`,
  `-0.145782`, `+0.237792`, `-0.173504`, `-0.307404`, `+1.111464`; only `4/8`
  are positive. Every leave-one-out aggregate remains positive, minimum
  `+0.108401`, but the preregistered 5/8 directional and 7/8 strong gates fail.
- **Controls and recovery:** output-bit-flip `-0.212425`, wrong nonce `+0.045371`,
  byte rotation `+0.010570`; specificity fails. Zero exact keys, one exact byte of
  256, zero exact 16-bit blocks; million-decoy ranks span `10,875..644,297`.
- **Decision:** `NOT_REPLICATED`. Aggregate-positive and primary-over-shuffled
  gates pass; target sign, paired-z and control-specificity gates do not. No stable
  keybit, recovery or SOTA claim is made.
- **Post-reveal breadcrumb:** every O1C-0013 BUILD-fitted candidate was reconstructed
  without using O1C-0014 for fit. h64/h96/h65 remain positive at `+0.139097`,
  `+0.233784`, `+0.188340` bit/key, while ARX24 and ARX24+Motif12 are `-0.374410`
  and `-0.355199`. A fixed equal-logit h96+h65 diagnostic gives `+0.229` bit/key,
  `1066/2048`, `6/8` positive and `z=2.107`; this selects only the O1C-0015
  architecture and is not an O1C-0014 claim.
- **Resources:** `306.194798` billed CPU seconds, `245.756482` wall seconds,
  `5,632` native branches, `302.578125` MiB peak RSS and `2,947,408` persistent
  bytes; zero sibling reads/writes, MPS or GPU calls.
- **Verification:** capsule 124/124; result
  `ecc06b011a95f6ceeec08641b68e1105511cf714cc250f9fe3b62e66c2af4c4a`;
  evaluation
  `69a3142f56b08f60890b4849ab9d71d4a68aecb4ad5db3a0f24b304cf041b6ef`;
  prediction set
  `5b5912420948fef68b4be4a4fb171c5927286e0c9e6acfb9d1c0f48d3302a683`.
- **Next action:** O1C-0015 freezes exact h96 plus one fixed equal-logit h96+h65
  ensemble and attacks 32 new sealed keys. O1C-0014 may choose that successor but
  never enters its fit or result. Query-rooted carry cones remain the mechanism
  fallback if the unary channel fails.
- **Artifact:**
  `runs/20260717_084847_O1C-0014_full256-frozen-reader-blind-replication-v1/`;
  manifest
  `741718cbc6b63de24f4d9c89cd2aedc8e9779a0ebb38adc4d40666e97ce24bcf`.

## O1C-0015 — Polyphase blind replication (pre-run freeze)

- **Recorded:** 2026-07-17T09:46:03+02:00
- **Implementation commit:** `26709cde97df26dc8bfebf99eb108dc0d58f4281`;
  canonical execution must use the subsequent clean preregistration commit
- **Claim level:** `VALIDATION` pending; no result claim and zero fresh O1C-0015
  target entropy calls at freeze time
- **Hypothesis:** a fixed equal-logit ensemble of exact O1C-0013 h96 and a
  deterministic h65 reader reconstructed only from O1C-0013 BUILD/CAL removes
  reproducible code length from 32 fresh standard twenty-round ChaCha20 keys with
  all 256 bits unknown and only public counter, nonce and output visible.
- **Frozen readers:** exact h96
  `796e79ec932b990a59ecbc34216c4878b9279bae3bb136fe0832e580bcb2e9f8`;
  reconstructed h65
  `b7dd365753bf2ca131c2c263f3c04e5e644d9d438feaf17a5a313790dcf8409d`;
  arm-matched shuffled h96
  `6dd8b6c09c4593228cfafe545bdff4c6e6b9953ba013fff35f97ac87c8ab3cb1`;
  shuffled h65
  `d9077567e1ffd6b73d673fdca22626495fb213057c0a203a0cd1c264d15b00d6`.
- **Composition:** persist h96, h65, `0.5*h96+0.5*h65` logit ensemble and the
  identically composed shuffled control for every target. One unchanged 512-
  assumption public sweep feeds all views; 32 targets plus three controls equal
  exactly 17,920 conservatively billed native branches and 67,584 bytes maximum
  live target state.
- **Lifecycle:** freeze protocol before 32 OS-random keys; persist all factual and
  control posteriors before any reveal; exact assumption-swap complements; no
  target key/internal state, O1C-0014 feature/label/fit, sibling read/write, MPS or
  GPU path.
- **Decision:** directional requires positive ensemble compression, positive exact
  h96 compression, at least 18/32 positive targets and positive ensemble-over-
  matched-control margin. Strong additionally requires conditional and paired
  `z>=1.6448536269514722`, at least 22/32 positive and positive minimum leave-one-
  out compression. Polyphase promotion is separate and requires positive mean
  ensemble-minus-h96 compression with paired conditional
  `z>=1.6448536269514722`.
- **Budgets:** 1,600 CPU s, 1,400 wall s, 384 MiB peak RSS, 24,000,000 persistent
  bytes, 17,920 native branches, 32 fresh keys and zero sibling/MPS/GPU calls.
- **Verification before entropy:** canonical `tests/` suite `317 passed, 9 skipped,
  51 subtests`; targeted O1C-0015/CLI `33 passed, 12 subtests`; changed-file Ruff,
  format, compileall and diff checks pass. Independent reconstruction reproduced
  the reader hashes and full-grid output equality.
- **Next action:** wait for the sibling resource gate, launch exactly once from a
  clean source commit, verify the immutable capsule, then publish the frozen
  classification without target-time tuning.

## O1C-0015 — Polyphase blind replication (post-run operational outcome)

- **Recorded:** 2026-07-17T11:46:03+02:00
- **Execution commit:** `2f53cc775d316c719482c4cb64fa2e5d108f7647`
- **Claim level:** `OPERATIONAL_FAILURE`; no scientific inverse result or efficacy
  classification is available.
- **Lifecycle truth:** 32 targets were generated, all 32 predictions plus three
  controls were frozen, and all 32 targets were then revealed once in process
  memory. The late resource gate fired before any reveal receipt, evaluation or
  final scientific report was persisted. The sequence-3 durable checkpoint says
  zero reveals only because it records the last persisted pre-reveal phase; exact
  code-path audit establishes `32 generated / 32 revealed in memory / 0 persisted
  reveals`.
- **Decision:** all 32 targets are burned and may never be replayed. No bit count,
  NLL, compression, rank, exact-key count or replication decision can be claimed.
  O1C-0014 remains the strongest completed scientific result.
- **Resources:** the run exceeded CPU `1600 s`, wall `1400 s`, and peak RSS
  `384 MiB`. The old exception path discarded the exact values, so only those
  strict lower bounds are available. The planned 17,920 native branches completed.
- **Verification:** immutable capsule 579/579; manifest
  `326bc30a1499f6479d306df43b17ec390c020832bb5d1816fa8ab9f7f9660314`;
  prediction set
  `f2958da162a2dca74f2c5dd62ccb45f3d764be7c8f71200ee3afba8409a62116`.
- **Artifact:**
  `runs/20260717_103252_O1C-0015_full256-polyphase-blind-replication-v1/`.
- **Next action:** use a new attempt ID and entirely new keys; preserve the
  scientific mechanism while moving resource enforcement before reveal and
  persisting terminal truth before any post-reveal failure decision.

## O1C-0016 — Budget-corrected polyphase replication (pre-run freeze)

- **Recorded:** 2026-07-17T11:46:03+02:00
- **Implementation commit:** `4f4c5280ecf876083222138db4cb55dae9e2dfca`;
  canonical execution must use its clean preregistration descendant.
- **Claim level:** `VALIDATION` pending; zero O1C-0016 target entropy calls at
  freeze time and no result claim.
- **Scientific identity:** exact O1C-0015 readers, h96+h65 equal-logit composition,
  matched shuffled controls, public-only attacker boundary, decision gates,
  67,584-byte live-state bound, 17,920 native branches and 32-target panel are
  unchanged. All 32 keys are entirely new; no O1C-0015 public view, prediction,
  reveal or target is read or reused.
- **Operational delta only:** soft ceilings are 3,000 CPU-s, 3,000 wall-s and
  768 MiB peak RSS. A complete resource snapshot and gate now occur before reveal;
  after reveal, complete truth/evaluation artifacts are persisted before a
  terminal resource classification.
- **Frozen config:** `configs/full256_polyphase_replication_v2.json`; SHA-256
  `054e8b05c7824cf4c47f509d6a4977e3feac7e5df5ce006f55948b93554daaa6`.
- **Next action:** launch once from the clean preregistration commit and classify
  only by the frozen gates. O1C-0017's adaptive h65-all/top32-h96 live-causal
  fidelity probe follows only after O1C-0016; its deterministic work model predicts
  `19.79%` requested conflict-work saving.

## O1C-0016 — Budget-corrected polyphase replication (completed outcome)

- **Recorded:** 2026-07-17T12:20:25+02:00
- **Execution commit:** `30dfd1dfe29afd2ad89c8508e5c4a75da065a5e3`
- **Claim level:** `VALIDATION` negative; lifecycle and resource mechanism passed
- **Classification:** `NOT_REPLICATED`; polyphase architecture `DO_NOT_PROMOTE`.
- **Sealed result:** ensemble `4093/8192`, accuracy `0.4996337891`, compression
  `-0.0782490971` bit/key and conditional `z=-0.4165615`. Only `11/32` targets
  are positive. Exact h96 gives `4052/8192` and `-0.1749999959`; h65 gives
  `4100/8192` and `-0.0339132617`; the matched shuffled ensemble gives
  `4100/8192` and `+0.0019763046` bit/key.
- **Frozen decisions:** the primary loses to shuffled by `-0.0802254017` bit/key
  with paired `z=-0.5553579`. The ensemble improves h96 by `+0.0967508988`, but
  loses to h65 by `-0.0443358354`; promotion z `1.0044702` is below the frozen
  threshold.
- **Ranks and recovery:** byte top-1/top-4/top-16 counts `4/16/61` against uniform
  expectations `4/16/64`; zero 16-bit top-16 groups; best million-decoy rank
  `45,147` has 32-try null probability approximately `0.772`; zero exact keys.
- **Coordinate robustness:** six coordinates reach at least `22/32` versus `6.41`
  expected under fair bits; maximum `24/32` has familywise null probability about
  `0.592`; none reach `32/32`. O1C-0014-to-O1C-0016 coordinate compression
  correlation is approximately zero.
- **Controls:** output-bit flip `+0.253971`, wrong nonce `-0.078066`, byte rotation
  `+0.515872` bit/key; specificity fails.
- **Mechanistic breadcrumb:** target-level h65 primary and shuffled compression
  correlate `0.999905`. Shuffled-h96 logits are zero and shuffled-h65 is, to
  residual below `4e-9`, `0.38857049` times primary-h65. The frozen reader family
  tracks common-mode public-instance difficulty/amplitude without portable hidden-
  key orientation.
- **Resources:** `1972.624545` billed CPU seconds, `1620.537008` wall seconds,
  `414.8125` MiB conservative peak RSS, `17,920` native branches, `67,584` live
  target bytes and `6,768,561` persistent bytes; every frozen gate passes.
- **Independent verification:** 680/680 manifest members; all 32 commitments and
  independently recomputed ChaCha20 outputs match. Manifest
  `fd0469885ee436414f94d708006cc40d86fc730d25b618167c7d664b3fe195ea`;
  result
  `6146dbfe10e1add60fe5d16f133c5b1acdced42bcf2249561926d26ee0e11652`.
- **Conclusion:** close exact global h96, direct h65 and their fixed equal-logit
  ensemble as inverse readers. Preserve the causal event substrate. O1C-0017 uses
  no fresh entropy: cross-fit bounded nuisance rejection, residual event encoding
  and adaptive sensing on self-generated known-key folds. Advance to O1C-0018 only
  after repeated held-out NLL lift over a norm/spectrum-matched coordinate-
  destroying null.
- **Artifact:**
  `runs/20260717_115325_O1C-0016_full256-polyphase-blind-replication-v2/`;
  forensics `research/O1C0016_POST_REVEAL_FORENSICS_20260717.md`.

## O1C-0017 — Online anonymous-channel self-discovery gate

- **Recorded:** 2026-07-17T14:12:09+02:00
- **Execution commit:** `22ea4dd0bfedd3134f82624ea434c9b339f35a73`
- **Claim level:** `VALIDATION` synthetic mechanism; no cryptanalytic, learned-
  picker, stateless-baseline or O1-memory-necessity claim.
- **Classification:** `MECHANISM_PASS`; every predeclared scientific, lifecycle,
  structural and resource gate passed.
- **Frozen experiment:** eight deterministic reveal-delayed BUILD episodes followed
  by five prediction arms on 16 disjoint synthetic full-256 evaluation episodes.
  The controller receives 330 anonymous raw channels but never the hidden channel
  index. Complete coordinate coverage is fixed, so action selection is not scored.
- **Primary result:** `3286/4096` bits, accuracy `0.80224609375`, mean NLL
  `213.6912579064` and mean compression `+42.3087420936` bits. All `16/16`
  targets are positive; target correct-bit range is `195..213`.
- **Controls:** hidden-channel ablation `-4.3926511273` bits, shifted-label learner
  `-0.4561548402`, untrained reader `-7.3367374797`, and the primary learned raw
  end-of-stream O1 field `-4.9225787896`. Primary margins are `+46.7013932209`,
  `+42.7648969338`, and `+47.2313208832` bits respectively.
- **Structural result:** exact polarity-swap antisymmetry, common-only zero
  orientation, complete 256-coordinate coverage and constant `21,472`-byte fast
  state all pass. Predictions were persisted before any evaluation label scoring.
- **Resources:** 29,184 action observations, `78.088885` CPU s, `79.852657` wall
  s, `286.4375` MiB peak RSS, 285,581 persistent bytes and zero fresh entropy,
  native solver, sibling read/write, MPS or GPU calls.
- **Verification:** 18/18 capsule members; manifest
  `59f1f59b4e24545391cb06cd2bee395285d4385c893af36d18def28bcb3858fd`;
  result
  `609014695bc3013bb971d7d05b682d18797af5c9d9cd31561cdc41de120ff28c`;
  prediction freeze
  `a2f5a8ba939bdedf9fdce4bb1e0dabac9fc3ac850a3b9e249b9b2f1d3abafba7`.
- **Conclusion:** the fast/slow architecture can learn a useful oriented feature
  without being handed a scalar signal and can retain 256 addressed readings after
  the raw holographic end field loses them to crosstalk. The untested question is
  whether attacker-valid full-round proof/carry streams contain such a feature.
- **Next action:** preserve the controller and all five arms; replace only the
  synthetic generator with deterministic known-key standard twenty-round ChaCha20
  paired-proof pools, multiple horizons and a sub-exhaustive learned-picker budget.
- **Artifact:**
  `runs/20260717_140953_O1C-0017_full256-online-self-discovery-v1/`.

## O1C-0018 — Full-round online real gate

- **Recorded:** 2026-07-17T15:59:32+02:00
- **Execution commit:** `f40e71aa8ed80b4653acf44d98e14eabec18a955`
- **Claim level:** `TEST` full-round reader/picker gate; no recovery, sealed-target
  or cryptanalytic SOTA claim.
- **Classification:** `NO_RAW_SIGNAL_PICKER_UNINTERPRETABLE`; every structural,
  lifecycle and resource gate passed.
- **Frozen experiment:** four deterministic reveal-delayed BUILD keys, then two
  disjoint DEVELOPMENT keys under standard twenty-round ChaCha20. The public probe
  receives counter/nonce/output and generates H64/H96/H65 paired-proof pools while
  all 256 key bits and target traces remain unavailable. Predictions, both slow
  states and all trajectories are frozen before DEVELOPMENT labels.
- **Raw reader:** learned Bit-Vault `-1.400387/-1.168901` bits, mean `-1.284644`;
  untrained mean `-2.009015`; learned-minus-untrained `+0.724371`. Coordinate
  rotation is `+0.203963` mean and direct final O1 is `-0.093388`, so the raw gate
  fails.
- **Policy result:** true reward W1/W2/W3 means
  `+0.243511/-0.124100/-0.507493`, IAUC `-0.085264`. Shifted IAUC is `-0.306661`,
  static `+0.177296`, shortest `-0.156428`, hash `+0.035494`. True is best W1 on
  both targets and beats shifted reward in all six target-by-checkpoint cells, but
  does not beat all controls on both targets.
- **Agency forensics:** the first true decision contains coverage contribution
  `0.5`, exploration `0.013378` and learned reward `0.001955`; mean learned W1
  score share is about `0.17%`. True/shifted common-action rank correlations are
  `0.970..0.996` through W2, and cross-target true correlation is
  `0.986/0.995`. The hash shortlist and hard minimum-coverage gate dominate.
- **Accumulation forensics:** the reader trains a cumulative addressed query while
  deployment repeatedly adds that query. Direct final O1 is `1.191256` mean bits
  better than the exhaustive re-integrated vault. BUILD reward correlation is
  `0.013824` pairwise and `0.023765` leave-one-out because credits are mixed across
  changing readers. H65-only is post-reveal positive on both consumed targets at
  `+0.124720/+0.083065`; it is not promoted.
- **Structural result:** exact polarity antisymmetry, common-only zero, nested
  checkpoint paths, bounded state, prediction-before-label freeze and unchanged
  slow states all pass. Six pools contain exactly 3,072 native branches.
- **Resources:** `545.024331` CPU s, `510.875` elapsed wall s, peak RSS
  `315,703,296 B`, persistent artifacts `13,139,765 B`; zero fresh entropy,
  sibling reads/writes, MPS or GPU work.
- **Verification:** 51/51 capsule members; manifest
  `fcbf43c99994c0debe5b39bb3e734ea1d1e23ba58e89b10ff2bb7e23886493fb`;
  internal result
  `db92bd86849ff93e0f9b935a72f64f1b4bd46b134747c913ee82e5d772ac11c9`;
  prediction freeze
  `529356d380baec494ddfe0710e8b9cf0f85308c50b2913600e4c39b9a041c30e`.
- **Conclusion:** preserve the public proof sensor and the true-versus-shifted
  breadcrumb, but replace double integration, nonstationary credit, hash-only
  observability, compulsory breadth and forced spending. O1C-0019 uses local
  multiresolution packets, learned incremental/gated evidence, reader-bound credit,
  all-address preview, soft no-starvation attention and HOLD/STOP/DECAY.
- **Artifact:**
  `runs/20260717_152827_O1C-0018_full256-online-real-gate-dev-v1/`;
  forensics `research/O1C0018_POST_REVEAL_FORENSICS_20260717.md`.

## O1C-0019 — Artifact-only BUILD-LOO gate (implementation freeze)

- **Recorded:** 2026-07-17T17:29:19+02:00
- **Implementation commit:** `27cd5b1f1e3172218c9c993846f1dcc950bb909a`
  (base runner `dc249ad`; deterministic commitment hardening `27cd5b1`).
- **State:** runner/config frozen and tested; no run capsule or efficacy result yet.
- **Source:** four immutable BUILD `.fap` files from O1C-0018, verified through
  manifest `fcbf43c99994c0debe5b39bb3e734ea1d1e23ba58e89b10ff2bb7e23886493fb`
  and artifact index. Discovery reads `8,336,169` bytes and never invokes the
  deterministic key oracle.
- **Protocol:** four symmetric leave-one-BUILD-out folds. Each fresh fold reader
  learns on the other three packet-local H64->H65->H96 streams with four frozen
  replay passes per episode; the episode-equal critic is then refit from zero and
  bound to the final reader SHA.
- **Frozen arms:** learned stationary ACTION/STOP; identical learned picker with
  STOP disabled; shifted-label stationary critic with byte-identical reader and
  contexts; fold-local static packet reward; pool-blind uniform hash; fixed-order
  exhaustive learned reader and deterministic untrained reader.
- **Work:** nested caps `16,384/32,768/49,152`; complete field `49,152` paired
  physical conflicts; zero pool generation and zero native solver branches.
- **Lifecycle:** every fold's slow states, paths, predictions and ledgers are
  persisted before its held-out label is reconstructed. STOP must be an exact
  route prefix of the no-STOP twin. DEVELOPMENT pools remain untouched by O1C-0019.
- **Verification:** targeted runner/controller/critic suite `29 passed` plus `5`
  subtests in `6.50 s`; pycompile, Ruff, real four-pool discovery and exact config
  loading pass. A one-fold, three-training-action real-artifact micro-smoke persisted
  one learning freeze and one prediction freeze, produced policy shape
  `1x5x3x256` and raw shape `1x2x256`, and passed every structural gate with zero
  solver/pool generation. It used `2.558903` CPU s, `2.803259` wall s and
  `315,359,232` B peak RSS. The original full-report SHA included volatile
  timing/RSS and was therefore retired before execution. Two new Python processes
  now reproduce scientific result SHA
  `79648ab86896b3ea5ee1b7acb74983057ff32b9901da18905a46ae073c8f36a8`,
  learning freeze `1fbddd26a41fbb31d49538bd71b13a93ccc6507171a63eb581596e42cc850a0e`,
  prediction freeze `5d711b317c9c2315f0046727e3848aa598bf7e260d51905c9a7b99e702ff04e5`
  and both global slot-ledger hashes byte-exact. Runtime metadata has a separate
  execution-report SHA.
  Its `BUILD_LOO_NO_TRANSFER` label is a deliberately undertrained wiring-smoke
  outcome, not scientific evidence and not an O1C-0019 execution.
- **Resource interlock:** sibling W52 is active, with two additional one-core
  CaDiCaL processes observed. The heavy four-fold gate is intentionally deferred;
  only light validation ran. System memory-pressure query reported 30% free.
- **Resume:** recheck W52/process/RAM state. When clear, run
  `PYTHONPATH=src python -m o1_crypto_lab.full256_multiresolution_build_loo_run --config configs/full256_multiresolution_build_loo_v1.json`
  from the clean implementation commit; do not alter config or consume DEVELOPMENT.

## 2026-07-17 — O1C-0019 deferred execution armed (non-attempt)

- **Recorded:** 2026-07-17T18:40:03+02:00
- **Operational commits:** `0158a92`, `e23cd77`, `4511a06`; scientific freeze
  remains `27cd5b1f1e3172218c9c993846f1dcc950bb909a` and was not changed.
- **Discovery:** the eight sibling launcher PID files contain stale PIDs. A dynamic
  read-only process scan finds 24 live identities: eight production shell/
  `caffeinate` companions, eight A528 Python launchers and eight native A526 workers.
- **Interlock:** PID `67247` owns an inherited `flock`, polls every 60 s, and was
  acknowledged only after `setsid`, durable-log redirection and a real host
  preflight. Release requires all eight progress envelopes terminal for three
  identical polls, no related process, at least 25% free memory, load/core at most
  `0.75`, a clean descendant tree, and exact config/runtime hashes including
  `pyproject.toml`. The eventual run gets its own PID-bound `caffeinate` companion.
- **Verification:** 17 watcher tests cover stale/restarted PIDs, read-only sibling
  access, terminal geometry/bindings, final-snapshot races, duplicate exclusion,
  real detach ACK/failure, and fork/exec lock survival. Real preflight saw
  `58,078/16,777,216` cells (`0.3462%`), all eight workers running, 37% free memory,
  clean tree and exact scientific hashes. Lock file and live daemon both report
  PID `67247`; log is `runs/.o1c0019-w52-interlock.log`.
- **Scientific state:** no O1C-0019 capsule, target reveal or efficacy number was
  produced. The watcher is operational infrastructure, not cryptanalytic evidence.
- **Resume:** do not manually start O1C-0019. Inspect the ignored log if needed;
  the watcher will exec the exact frozen command only after every release gate is
  green and will retain the same lock throughout the scientific process.

## O1C-0020 — Learned-mask MQAR-256 exact retention

- **Recorded:** 2026-07-17T21:14:43+02:00
- **Execution commit:** `3aefaf7a88aaf425bd52bc1c56614348a024ba1c`
- **Claim level:** `VALIDATION` synthetic routing/retention mechanism; terminal
  subcondition (a), no cipher inversion, causal-evidence or recovery claim.
- **Classification:** `EXACT_256_LEARNED_GATE_RETENTION`; every scientific,
  lifecycle, state and resource gate passed.
- **Frozen experiment:** 32 BUILD seeds train only `input_gate.weight` of the O1
  core with a paired logistic route-margin objective. Eight disjoint CAL seeds
  freeze threshold `2.6524462699890137`. Four never-used EVALUATION seeds each
  receive the same 256 binding tokens embedded in stable public streams with
  `H=0/65,536/1,048,576` distractors. Address, value and token features are public;
  no family ID, truth mask or route label enters the deployment API.
- **Primary result:** every one of 12 EVALUATION cells accepts exactly 256 tokens,
  with `TP=256`, `FP=0`, `FN=0`, `256/256` randomized-query recall and complete O1
  replay. For each seed the full live-state SHA is byte-identical at all three
  lengths. The primary slow state is unchanged throughout evaluation.
- **State:** exactly `352` live bytes: `288` O1 fast-state bytes plus a `64`-byte
  packed value/validity vault. Model external index, retained transcript and
  stream-length-dependent state are all zero. The 2,216 fp32 slow parameters
  (`8,864` raw bytes; `9,767` canonical bytes) are billed separately. Evaluator
  masks and freeze receipts are explicitly excluded and separately accounted.
- **Learning gate:** zero errors on 8,192 CAL tokens, sampled signed margin
  `+0.468234777`; analytic worst-case margin `+0.454628304` over every legal
  family/payload/address/nuisance token. Shuffled-label training has 4,096 false
  negatives and a negative certificate. A 4,096-token literal replay containing
  all 256 bindings and 3,840 rejections is byte-identical to sparse compaction.
- **Controls:** shuffled-label, untrained, cue-rotated, cue-ablated and all-open
  arms fail every longest-stream cell and are strictly below primary. Matched
  64-slot CountSketch and 64-channel holographic stores obtain `68.1641%` and
  `77.6367%` mean accuracy with zero exact cells. A `2^20` no-binding stream has
  zero accepts/updates and holds the initial state byte-exact. The actual oracle
  ceiling is reconstructed and replayed only after the public prediction freeze.
- **Lifecycle:** gate slow states freeze before any EVALUATION stream is generated;
  all public masks, recalls, state bytes and storage controls freeze before one
  truth reveal. A second runner invocation returns `already-finalized-no-replay`.
  All 21 capsule members independently pass SHA-256 verification. Independent
  audit also checks every binary offset and vault/recall correspondence. One P2
  carry-forward remains: revealed truth bitplanes are deterministically
  reconstructible and commitment-bound but were not persisted as standalone raw
  artifacts; O1C-0021 will persist them post-reveal without replaying O1C-0020.
- **Resources:** `9.55336` CPU s, `9.914966` elapsed s, peak RSS `438,747,136 B`,
  persistent artifacts `945,387 B`; 23,366,656 gate-token evaluations and
  10,485,760 training exposures; zero solver branches, entropy, sibling reads/
  writes, MPS or GPU calls.
- **Commitments:** manifest
  `8380a3a1bbf826e62fbaa99f25e0ea1ba41f7020c101238b867ac99201077c59`;
  scientific result
  `6c12a0fcb9e0b58a86b8bea340ea475294b530372c9a9a28ddaa62724cab8cb5`;
  gate freeze
  `0b027d4f0cd078fd775e8e20b8793b92231ad014205fb3ae644bbb24208ccfd0`;
  prediction freeze
  `f898ef2fdff2180f1d7d66d53bf295d439761b0d13c7ba2f8072a3251d1d1523`.
- **Conclusion:** terminal subcondition (a) is achieved. Freeze this state API.
  O1C-0021 must replace explicit one-shot values with weak, contradictory,
  reliability-varying coordinate evidence and require learned posterior
  accumulation against equal-work controls before mapping the API to real paired
  solver/carry/proof events.
- **Artifact:**
  `runs/20260717_211433_O1C-0020_selective-mqar-256-learned-gate-v1/`.

## 2026-07-17 — O1C-0021 causal-evidence source freeze (non-attempt)

- **Recorded:** 2026-07-17T23:46:49+02:00
- **Source freeze:** `4ba1cc61c3b786139749c3e57137e3ba7ae6cf74`; five new
  O1C-0021 files, clean worktree, no formal capsule or EVAL entropy consumed.
- **Mechanism:** a 352-byte O1 live state receives only public marker/evidence/
  nuisance events and signed weak votes. BUILD outcomes train temporal reliability;
  EVAL truth never enters execution. An independent O1-O-targetable FSM owns its
  256-byte evidence vault, one-byte delayed marker and two uint64 counters for an
  exact 273-byte live state plus a frozen 64-byte slow table.
- **Scratch breadcrumb:** the pre-hardening 480-step broad DEV run recovered
  256/256 on both non-formal seeds in `134.522567` wall seconds on one CPU thread;
  O1 compression was `255.999999725 / 255.999960508` bits and independent-
  replacement gains were `98.7501 / 115.1371` bits. This is development evidence,
  not the formal result and not ChaCha20 inversion.
- **Hardening:** FSM route/state is independent of O1; complete state bytes and
  prefix hashes are duplicate-gated; complement, opaque-ID and coordinate
  equivariance are mandatory. FSM work is exact at `262,144` BUILD outcome
  lookups, `524,288` CAL table lookups and `1,835,008` EVAL table lookups. Missing
  or precedence-masked integrity gates now fail the runner.
- **Verification:** Ruff, pycompile and 31 focused mechanism/runner tests pass.
  Three independent read-only audits report no remaining P0/P1 blocker. Literal
  O1-O graph compilation is not claimed until a graph is emitted and replayed.
- **Resource decision:** sibling W52/A539 work is still active. Per the lab
  resource contract, the post-hardening broad recheck and one-shot four-seed
  formal EVAL were not started.
- **Resume:** when sibling compute clears, rerun the committed two-seed broad DEV
  check. If unchanged, execute
  `PYTHONPATH=src python3 -m o1_crypto_lab.causal_evidence_stream_run --config configs/causal_evidence_stream_256_v1.json`
  exactly once from a clean commit, then publish the capsule and update terminal
  condition (b).

## 2026-07-18 — O1C-0022 real-packet causal-vault source freeze (non-attempt)

- **Recorded:** 2026-07-18T00:52:15+02:00
- **Source freeze:** `ce56ba44ef9fe8583c0603ab145afa6133849954`; nine new
  config/design/result/code/test files, no O1C-0022 reservation, capsule, label
  score, fresh entropy or scientific efficacy result.
- **Mechanism:** each future finalized O1C-0019 fold restores its exact frozen
  reader and replays immutable O1C-0018 BUILD pools. Native incremental
  `q_after-q_before` values at H64/H65/H96 stream into raw/normalized float arms
  and the exact 352-byte O1C-0021 int8 vault. One label-free nonzero-median scale
  per horizon is fit from public training deltas; posterior scales are constrained
  to a nonnegative 401-point grid so calibration cannot reverse orientation.
- **Full-width intervention:** nested public coordinate sets K=12/52/128/256 keep
  all 256 target bits unknown. The exact frozen budget is 32 reader replays,
  17,664 packet slots, 1,130,496 public work units and 7,391,232 calibration value
  evaluations; upstream reader state is billed separately from the 352-byte
  accumulator. No new pool or native solver branch is allowed.
- **Controls and lifecycle:** raw float, normalized float, int8 vault, last-only,
  unit-sign, coordinate-shuffled and zero-prior arms freeze fold-locally before
  that fold's held-out label is used. A pass requires every K256 fold positive,
  +1 mean bit, strict K-growth, 90% float preservation and positive K256 margins
  over shuffled, unit-sign and last-only. Actual swapped-pool antisymmetry,
  duplicate byte invariance, coordinate commutation, finite state and exact work
  override efficacy.
- **O1-O integration:** the bridge emits literal
  `CAUSAL || uint16_be(1) || zlib(msgpack(graph))`, lets the real local O1-O
  KnowledgeEngine select the exact triplet, assembles its standard fragment and
  byte-replays a 64-byte table into the independent 273-byte FSM. Native and
  internal dependency-free MessagePack are byte-identical. The external O1-O tree
  is left without files or caches from the test. This is composition parity, not
  cryptanalytic evidence or a formal O1C-0021 table export.
- **Negative breadcrumb:** an exact 1.5-second exploratory replay of 4 regimes x
  8 handcrafted family masses failed at every K and smoothing alpha. The least
  negative K256 member was 519/1,024 correct but `-213.404152` code bits. Preserve
  the learned 330D O1C-0019 reader; do not resweep scalar family sums.
- **Verification:** 17 focused core/runner tests, 10 native O1-O tests plus four
  subtests, and 34 direct O1C-0019/O1C-0021 regression tests plus 575 subtests pass.
  Ruff, format, pycompile, JSON, source pins and three independent P0/P1 audits are
  clear. O1C-0021's state-defining source bytes are bound to commit `4ba1cc6`.
- **Preflight:** live CLI exits 2 with `prerequisite-pending`, verifies the O1C-0018
  corpus and O1C-0021 state, reports no finalized/recoverable O1C-0022 and creates
  no reservation. The actual future O1C-0019 capsule remains intentionally
  unexercised until the watcher finalizes it.
- **Resource decision:** W52 remains active with eight workers; only light tests
  ran. O1C-0019, O1C-0022 and O1C-0021 formal execution remain unstarted.
- **Resume:** after watcher-finalized O1C-0019 exists, run
  `PYTHONPATH=src python3 -m o1_crypto_lab.o1c19_causal_vault_bridge_run --config configs/o1c19_causal_vault_bridge_v1.json`
  exactly once from `ce56ba4`. Promote a fresh DEVELOPMENT target only if the
  frozen real-packet gate passes; otherwise change only the stage named by its
  width/control classification.

## 2026-07-18 — O1C-0022 real-artifact ABI hardening (non-attempt)

- **Recorded:** 2026-07-18T01:14:34+02:00
- **Source hardening:**
  `ac5691c5a563e43c8dc1788cf22e183f4295e6ab`; the scientific O1C-0022 config
  and source freeze `ce56ba4` are unchanged. No attempt, reservation, label score,
  target, entropy or solver branch was created.
- **Gap closed:** the earlier tests exercised real O1C-0018 corpus discovery but
  mocked packet extraction. The new optional regression loads the immutable real
  `.fap`, instantiates a genuine untrained `MultiResolutionCausalController`,
  restores it through production `_fresh_extraction`, fits the real label-free
  median-absolute quantizer and executes the exact 352-byte bridge.
- **Exact smoke ledger:** K12, H64/H65/H96, 36 packet slots and 2,304 public work
  units per replay. Base, exact repeat and actual polarity swap total 6,912 reader
  work units. All 12 groups and 36 slots are accepted by the primary bridge.
- **Integrity:** the label oracle is patched to raise before config/corpus loading;
  it is never called. Extraction bytes repeat exactly; authentic q-deltas are
  finite and nonzero; actual swap delta and logit residuals are at most `1e-6`;
  duplicate application leaves primary and control bytes unchanged; the output is
  finite `7x256`, and primary state is exactly 352 bytes.
- **Verification:** Ruff, format and pycompile pass. All 18 bridge/runner tests
  pass. With the 10 native O1-O tests the focused surface totals 28 tests plus four
  subtests; the native path passes separately with `O1O_FORGE_ROOT` supplied. The
  real-artifact test itself passes in 1.39 seconds under the local pytest timing.
- **Boundary:** the reader is intentionally untrained and the K12 quantizer is fit
  on the same public replay. This proves production transport and invariants, not
  trained O1C-0019 compatibility, formal cross-pool K256 calibration or efficacy.
  Add the trained-fold version only after O1C-0019 finalizes.

## 2026-07-18 — A539/A541 read-only clause transfer (non-attempt)

- **Recorded:** 2026-07-18T01:14:34+02:00
- **Scope:** four stable sibling RACF-DES artifacts were SHA-256 verified and both
  `.causal` files reopened with native integrity checks. No sibling write, copy,
  local science run or O1C attempt occurred.
- **Direct result:** A539's training-frozen raw clause reader beat both declared
  controls on its first 12-target panel with zero recovery. On A541's fresh
  12-target panel, all five learned readers lost to both controls and zero of 108
  executed frozen top candidates matched.
- **Replication boundary:** unchanged A539 raw and centered anchors combine across
  24 prospective targets to `0.9848642579531143` and `0.9911105120337214` of the
  exact discrete-uniform geometric-rank expectation. The first-panel concentration
  is therefore not a portable additive single-position reader.
- **Transfer:** preserve projected clause identity, proof ancestry, prospective
  selection and immutable baselines. Do not add another single-position marginal
  or manual family sum. If and only if frozen O1C-0022 returns an all-float
  sensor/reader null, use consumed BUILD folds to test interaction-bearing signed-
  variable pairs, proof antecedents or exact candidate contradictions at matched
  work. O1C-0022 itself remains unchanged.
- **Artifact:**
  `research/A539_A541_TRANSFER_20260718.md` records exact hashes, direct metrics,
  derived 24-target arithmetic and the materialized-inference boundary.

## 2026-07-18 — O1C-0022 real-FAP payload sensitivity (non-attempt)

- **Recorded:** 2026-07-18T01:25:31+02:00
- **Source hardening:**
  `2d8bf69957fe689b75e61fea5cab8e9a693192ed`; frozen O1C-0022 science remains
  `ce56ba4`. No label, score, reservation, entropy, solver branch or target was
  consumed.
- **Discriminator:** a fourth K12 replay preserves the real source-stream hash,
  reader state, coordinate set, pair identities and final resource counters but
  zeros only the `float32[H,256,2,330]` branch-feature tensor. Its q-delta vector
  must differ from the authentic real-FAP vector.
- **Result:** the payload-ablated and authentic q-deltas differ. All four replays
  retain the exact 36-slot/2,304-work ledger, for 9,216 total reader work units;
  the label oracle remains unopened. The focused test passes in 1.18 seconds after
  formatting and lint checks.
- **Conclusion:** the real-artifact smoke now proves data-path sensitivity, not
  merely hash/address transport or a metadata-generated polarity. It remains an
  untrained K12 transport result and makes no claim about O1C-0019 efficacy or
  O1C-0022 cross-pool K256 calibration.

## 2026-07-18 — O1C-0023 deterministic native composer source freeze (non-attempt)

- **Recorded:** 2026-07-18T03:05:32+02:00
- **Source freeze:**
  `aa17eed6740edfdba18aaad487c93be8afaf5935`; composer SHA
  `ba241c00f1a3a501f426d89e514c2145d4d397559f52ff684704d803fd90939c`,
  runner SHA
  `79a37541e77dccfa7097cdbcdc56551eab96ce11d28b048fd3fd0fe50608727f`
  and policy SHA
  `96f49e703fce24d9e8675596caf202a22618ef7886be411b915fa8c943d2f9c8`.
  No O1C-0023 attempt, target, solver branch, entropy call or accelerator work
  occurred.
- **Authoritative input:** the runner accepts only the canonical manager-reserved
  finalized O1C-0022 publication. It verifies source ancestry, exact config and 38
  source hashes; all 384 indexed artifacts; four 36-artifact calibration and
  58-artifact held-out phases; eight scored artifacts; every freeze commitment;
  four K256 ledgers, executions and 352-byte states; and recomputed result,
  classification, gates, resources and operational status before reservation.
- **Composer:** the full result plus exact K256 quantization facts selects one
  canonical operator over operational/integrity replay, dilution, scale,
  quantization, true residual capacity, all-float sensor null, matched-control
  failures, robustness or prospective pass. Immutable failure memory closes only
  an exact scientific no-lift context; operational failure remains replayable and
  exhausted contexts require a novel policy extension. Fresh-target authorization
  is always false inside O1C-0023.
- **Native O1-O:** two Python `-I -B -S` children receive one opaque route, one
  data-only fragment and disposable byte-exact copies of eight pinned core files.
  Seven imported runtime files are origin/hash-attested. The original O1-O path is
  not disclosed; both sources must be byte-identical and are syntax-parsed but
  never compiled or executed. An inherited exclusive lease plus a 35-second child
  alarm prevents false concurrent recovery.
- **Accounting/recovery:** CPU and wall baselines start immediately after lease
  acquisition, before strict config, 384-artifact preflight, Git/source checks and
  assembly. Parent plus child CPU and parent/child/native RSS are enforced on
  success and retained on operational failure. Zero sibling writes is emitted
  only after an exact audit; otherwise the value is null with a separate observed
  lower bound. Prepared completed/failed/stopped capsules recover without replay
  or a surviving source config.
- **Verification:** 32 focused tests pass with one optional environment-driven
  integration skip. They include the exact synthetic 384-artifact capsule,
  canonical-authority negatives, unused-artifact and freeze corruption, exact AST
  tamper cases, real native double assembly, active-lease rejection and complete
  recovery truth cases. Ruff, Mypy, JSON validation and two final read-only
  semantic/adversarial audits clear.
- **Live state:** the real preflight verifies all local O1-O pins, returns
  `prerequisite-pending` because O1C-0022 is not finalized and creates no
  O1C-0023 reservation.
- **Boundary/next:** this is autonomous result-to-next-operator infrastructure,
  not efficacy or key recovery. After O1C-0019 and O1C-0022 finalize in order,
  execute O1C-0023 once from this freeze. Execute its selected mechanism only
  under a new source-frozen attempt ID.

## 2026-07-18 — O1C-0024 exact global posterior frontier

- **Recorded:** 2026-07-18T04:01:34+02:00
- **Source freeze:** `36133bc6e75349c2cd3999f60eee08f2cbeb903a`;
  decoder SHA `f57f20ae32311f1c5291953e9619a0bd32c31fa04ab969c8bf3a787dfd800fb8`,
  runner SHA `11d9a9a340dbc6a17ea32255c7a3a73fd989444f3d18b3930cb8827edc778652`
  and config SHA `d0b393ea14fc3594907b2ed1abf63f2ef7a5cbdecf6dc1bf29701a6c4889f84d`.
- **Capsule:**
  `runs/20260718_035947_O1C-0024_exact-factorized-posterior-frontier-v1`,
  manifest `44d2f75b53c7f0d0f08a431a12ee6bc90d24b860ef6d7de9218b34b535250c3f`;
  28/28 members independently verify with zero missing, mismatched or unexpected.
- **Hypothesis:** the old least-uncertain-coordinate cube is not a global
  factorized posterior beam. Exact all-coordinate subset-sum decoding should emit
  high-probability keys excluded by that cube and give honest rank/Hamming values
  at configured K.
- **Mechanism:** binary64 flip penalties are represented in common exact
  power-of-two integer units. Lazy add/replace children give deterministic
  `O(K log K)` global top-K over all 256 coordinates. Candidate generation accepts
  posterior plus K only; truth and exact 20-round public verification are separate
  post-freeze consumers.
- **Proof/control result:** exhaustive widths 3/6/10 match exactly. The synthetic
  full-round truth is global rank four while the matched two-coordinate cube cannot
  contain it. Factual verification hits rank four; identical wrong-nonce and
  one-bit-output controls have zero matches.
- **Burned result:** O1C-0016 target-0000 yields 65,536 unique score-ordered keys,
  no exact key, and no match in the first 4,096 exact public verifications. MAP is
  Hamming 117; the best global candidate is Hamming 110 at rank 15,405. The legacy
  complete 16-bit cube has oracle floor 108 but cannot contain the exact key. The
  global top-K score interval is only `-251.968003323662` to
  `-251.9751244505961`, confirming a nearly flat recovery frontier rather than
  useful key concentration.
- **Reveal boundary:** one pinned 680-entry manifest is parsed without scanning its
  member tree. Exactly publication, posterior and original freeze are read before
  the new frontier freeze; exactly one selected reveal and one selected evaluation
  are read afterward. START/COMPLETE phases are durable, all five selected member
  hashes bind the pinned manifest, no-follow traversal rejects links, and reveal,
  publication and evaluation identities cross-bind.
- **Work/resources:** 65,544 global candidates, 2,192 proof evaluations, 65,540
  legacy assignments, 20 synthetic plus 4,096 burned public verifications, zero
  solver branches/entropy/sibling/MPS/GPU. Runtime was 2.438174 CPU s and
  2.4539935 wall s; peak RSS 115,261,440 B (109.922 MiB); persistent artifacts
  2,890,445 B. Every resource gate passed.
- **Classification:** `EXACT_GLOBAL_FRONTIER_VALIDATED_BURNED_NULL` at
  `RETROSPECTIVE`; `terminal_c_achieved=false` and
  `cryptanalytic_signal_claimed=false`.
- **Breadcrumb/next:** global beam geometry is now solved and fixed. Do not enlarge
  K or tune the decoder on this opened target. Improve portable evidence
  orientation through O1C-0019/O1C-0022, then stream any frozen positive posterior
  through the unchanged O1C-0024 decoder and exact public verifier.

## 2026-07-18 — O1C-0025 logit-native frontier source freeze (non-attempt)

- **Recorded:** 2026-07-18T04:15:00+02:00
- **Status:** `INSTRUMENT` source freeze only. No O1C-0025 scientific attempt,
  target, result, reveal, solver work, entropy, sibling access or accelerator work
  was reserved or consumed. Source freeze:
  `b008e219bfcfb16d72383f236f96db25700c9f57`.
- **Mechanism:** the exact global 256-bit frontier ranks flip subsets in common-
  power-of-two integer units of the absolute binary64 natural logits. Rounded
  sigmoid probabilities and rounded division by `ln(2)` never determine rank;
  `/ln(2)` is display-only.
- **Fixed source slice:** the complete O1C-0022 prediction artifact is exactly
  57,344 bytes with shape `float64[4,7,256]`. The handoff selects only K256 arm
  `quantized_int8_vault`, an exact 2,048-byte `float64[256]` logit vector, and fixes
  the candidate limit at 65,536.
- **Lifecycle/provenance:** the supplied capsule manifest binds the artifact index,
  which binds the O1C-0022 held-out prediction freeze, its upstream O1C-0019
  prediction freeze and the public target. Foreign fold, target, action pool,
  vector, arm, width, byte count or hash fails closed before certificate freeze.
  This proves internal consistency; the future formal caller must resolve the
  authoritative finalized O1C-0022 capsule through `RunCapsuleManager`.
- **Verification:** 14 focused plus 18 neighboring tests pass, totaling 32 tests
  and 80 subtests. A non-formal CPU smoke emitted 65,536 candidates in `0.937653`
  wall seconds with `44,384,256` B peak RSS.
- **Boundary/next:** this fixes only the lossless deployment handoff and makes no
  signal or efficacy claim. Wait for the authoritative O1C-0022 outcome. Positive
  frozen K256 logits enter this unchanged frontier; an all-float null goes to the
  exact O1C-0023-selected operator. Never tune the decoder to create evidence.
- **Artifact:**
  [`O1C0025_LOGIT_FRONTIER_HANDOFF_DESIGN_20260718.md`](O1C0025_LOGIT_FRONTIER_HANDOFF_DESIGN_20260718.md).

## 2026-07-18 — O1C-0026 initial conditional design (non-attempt)

- **Recorded:** 2026-07-18T04:18:00+02:00
- **Status at record time:** `CONDITIONAL DESIGN` only; superseded by the proxy v2
  source freeze below. No O1C-0026 attempt, target, scientific run or result is
  reserved.
- **Activation:** O1C-0026 may proceed if and only if the authoritative finalized
  O1C-0023 decision and operator graph both select
  `proof_ancestry_pair_residual_v1` against the authoritative finalized O1C-0022
  all-real-primary-null result. Any other selection or incomplete provenance exits
  without reservation.
- **Question:** on the four already-consumed BUILD FAPs, test whether projected
  assumption-coordinate x ancestry-touch-coordinate interactions preserve
  orientation that O1C-0022's unary scalar reader collapsed. No fresh target,
  DEVELOPMENT FAP, solver branch, entropy, MPS or GPU work is authorized.
- **Boundary/next:** this design does not alter O1C-0024/O1C-0025 and cannot be
  launched manually to manufacture evidence. Preserve the active W52/O1C-0019
  interlock and execute the O1C-0019 → O1C-0022 → O1C-0023 chain first.
- **Artifact:**
  [`O1C0026_PROOF_ANCESTRY_PAIR_RESIDUAL_DESIGN_20260718.md`](O1C0026_PROOF_ANCESTRY_PAIR_RESIDUAL_DESIGN_20260718.md).

## 2026-07-18 — O1C-0026 proxy v2 source freeze and BUILD structural probe (non-attempt)

- **Recorded:** 2026-07-18T05:31:51+02:00
- **Source freeze:**
  `0af57fbeb6beaf69be66e64c3f0981227f829fd7`; policy SHA
  `2e2c1e56d4a9db94a575337a74e6523fe300f05bc5a2b21228ecfd151f808a7f`.
  No attempt or run capsule was reserved, and no label, target, solver branch,
  entropy, sibling write, MPS or GPU call occurred.
- **Mechanism:** v2 retains self-touch in dedicated bucket zero and hashes all
  off-diagonal touches into buckets 1..15. The complete touch sketch is divided
  by `sqrt(256)` before the two polarity-odd touch/context outer products. A
  fixed-point-free 256-cycle breaks pair identity while preserving primitive
  values; additive polarity-odd and even common-mode controls are energy matched.
- **Bounded state:** the offset ridge standardizes by
  `sqrt(sum(X*X)/768)`, uses unit regularization and folds nonnegative alpha into
  one effective `float64[768]` vector. Effective weights plus 256 posterior logits
  are exactly `6,144 + 2,048 = 8,192` bytes, with no retained FAP, feature matrix
  or transcript. Accounted simultaneous NumPy payload is `12,672` bytes; the
  warmed all-coordinate `tracemalloc` maximum is `14,529` bytes under the frozen
  `16,384`-byte process-local ceiling.
- **Label-free real replay:** all four hash-pinned BUILD FAPs produced primary and
  shuffled `1024x768` matrices in `1.609594` wall seconds at `105,955,328` B
  process peak RSS. RMS is `1.0497150e-5 / 1.0405888e-5` (ratio `1.008770`),
  cosine is `0.027591`, and only the same 85 genuinely branch-empty rows are
  identical.
- **Breadcrumb:** raw psi-odd self-touch is nonzero in `1610/3072 = 52.408854%`
  with RMS `0.005490716`; one off-diagonal cell is nonzero in
  `84273/783360 = 10.757889%` with RMS `0.000622317`. Self is `4.87x` denser and
  `8.82x` stronger, but global normalization prevents a diagonal-only proxy.
- **Verification:** 13 focused plus 42 neighboring tests pass (55 total, one
  optional native O1-O integration skip). Ruff, Mypy, JSON, pycompile and
  `git diff --check` pass; three read-only mechanism/API/math audits were folded
  into v2 before freeze.
- **Boundary:** this is `RETROSPECTIVE_STRUCTURAL_ONLY`, not a learned compression
  or key-recovery result. Formal O1C-0026 remains gated on authoritative O1C-0023
  selection. A null closes only `fap_ancestry_touch_bilinear_proxy_v2`; parent
  R07 and other 330D interactions remain open.
- **Artifacts:**
  [`structural report`](O1C0026_BUILD_ONLY_STRUCTURAL_PROBE_V2_20260718.md),
  [`exact JSON`](O1C0026_BUILD_ONLY_STRUCTURAL_PROBE_V2_20260718.json), and
  [`design`](O1C0026_PROOF_ANCESTRY_PAIR_RESIDUAL_DESIGN_20260718.md).

## 2026-07-18 — O1C-0026 conditional formal runner source freeze (non-attempt)

- **Recorded:** 2026-07-18T07:47:03+02:00
- **Source freeze:** formal runner commit
  `7855492ac754f156d5de9bbea65fd2b6cf1910f9` over proxy-v2 mechanism
  `0af57fbeb6beaf69be66e64c3f0981227f829fd7`; config SHA-256
  `17df7a8a1cc3100c13ef86d4d355783b97382700b6d68fcf045362183131efb4`
  and runner SHA-256
  `0e3ae438b9df8189a2042dc1a78db1a734350ebab64de2764e2ec4c773ff1ddf`.
- **Live preflight:** exits 2 with `prerequisite-pending` because authoritative
  O1C-0023 is not finalized. It creates no O1C-0026 reservation and performs no
  scientific work.
- **Truth-safe lifecycle:** the runner persists and reloads 16 inner-OOF freezes.
  The full label vector is parsed only after every projection freezes, then each
  held-out label is excluded from its own fold fit. Every outer and aggregate
  prediction freezes before that already-loaded own-fold label is scored.
- **Exact conditional work:** if and only if O1C-0023 selects
  `proof_ancestry_pair_residual_v1`, the runner opens exactly 4 BUILD and 0
  DEVELOPMENT FAPs, performs 64 ridge fits, 4,927,488 alpha-bit evaluations and
  4,096 diagnostic-bit evaluations.
- **Living state:** four persisted/reloaded 6,144-B primary weight vectors each
  create one transient `ProjectedResidualState`, covering 1,024 coordinates in
  total. Its weights plus mutable posterior are exactly 8,192 live bytes. Each
  resulting 2,048-B logit vector is persisted and reloaded for scoring, with a
  hard process-local scratch gate of at most 16,384 B.
- **Artifact graph:** 120 semantic artifacts are indexed; the complete prepared
  directory has 121 files including `artifact_index.json`. The verifier
  rehydrates provenance, predictions, labels, score classification, work and
  every resource envelope from persisted bytes.
- **Authority/recovery:** result JSON is candidate-only. Only completed
  operational metrics after semantic verification, the final source recheck and
  every budget gate may authorize closure of this exact proxy instance. An
  operational, stopped or publication failure closes neither the proxy nor R07.
  Recovery from a prepared-publication fault retries immutable publication and
  never reruns the scientific computation.
- **Verification:** 15 core plus 8 runner tests pass (23 focused total); scoped
  Ruff, Mypy, pycompile and `git diff --check` are clean, and the adjacent
  composer/frontier/capsule groups remain green.
- **Boundary:** this is an `INSTRUMENT` source freeze and synthetic lifecycle
  verification only; an activated capsule declares `RETROSPECTIVE`. No O1C-0026
  attempt, scientific run, result or signal exists.
- **Artifacts:**
  [`config`](../configs/proof_ancestry_pair_residual_run_v1.json),
  [`runner`](../src/o1_crypto_lab/proof_ancestry_pair_residual_run.py), and
  [`design`](O1C0026_PROOF_ANCESTRY_PAIR_RESIDUAL_DESIGN_20260718.md).

## 2026-07-18 — O1C-0027 full-256 polyphase sufficient state

- **Recorded:** 2026-07-18T09:08:36+02:00
- **Source/run identity:** source commit
  `f47a6dacd54a7d9c93bc41c0ee08902bf855e85d`; finalized capsule
  `runs/20260718_090248_O1C-0027_polyphase-sufficient-state-full256-v1`;
  manifest SHA-256
  `1361823ceb8711090b4773fd8409ced7123e490b71c30a2a9e41c5ec205c2023`;
  result SHA-256
  `6041fbb157cb96c98a988da60b0a88f958507b3c5d0e1b5cd8ebe2733280a568`.
- **Hypothesis:** a fixed bank of stable polyphase resonators is a
  stream-length-independent sufficient statistic of a once-consumed, full-256
  evidence stream for late-bound slot weights and temperature. Encoder, kernel
  and phase basis changes are not hot parameters and must require replay.
- **Input/control:** one deterministic, target-free
  `float32[384,3,256]` source with a regime switch before group 193. Primary,
  rechunk, exact polarity-swap and prefix arms are matched by explicit work;
  a collapsed-slot negative control distinguishes genuine reader geometry from
  scalar rescaling. There are zero target, label, entropy, outcome, solver,
  sibling, network, GPU, MPS, gradient or optimizer accesses.
- **Result:** `POLYPHASE_SUFFICIENT_STATE_PASS`; all 12 frozen gates pass.
  Primary and rechunk states are byte identical, polarity swap negates all complex
  slots and readouts exactly, serialization roundtrips exactly, coverage/clock
  accounting is exact, and an independent chronological complex128 recurrence
  stays inside the derived float32 error envelope.
- **Hot-reader result:** four readers query one immutable final state with zero
  stream reingestion and zero state writes. Their minimum pairwise RMS after
  normalization is `0.08166284453308809`; the collapsed-bank maximum is
  `1.2395688701142996e-16` and correctly fails the distinctness gate. Encoder
  order, one kernel timescale and one phase wavelength each raise
  `ReplayRequiredError` before computation.
- **Bounded state/work:** one state is exactly 25,096 bytes at T=0/193/384;
  four deployment arms are 100,384 bytes. The run bills 294,912 generated
  evidence values, 4,131,840 production resonator-cell updates, 12 successful
  readouts and 3 replay-required probes.
- **Resources:** 0.081856 CPU seconds, 0.094719 measured wall seconds and
  0.122845 complete-capsule seconds at 41,304,064 B peak RSS; persistent artifacts
  occupy 164,132 B. Programmatic verification checks 22 members with no missing,
  mismatched or unexpected paths.
- **Interpretation:** this answers the continuous-machine question narrowly and
  usefully. O1 may keep streaming while reader weights/temperature switch after
  ingestion; changing the evidence encoder, recurrence or phase binding still
  needs replay. This is synthetic mechanism validation, not a cryptanalytic
  signal or full-round key-recovery result.
- **Next action:** adapt immutable O1C-0022 `PacketDeltaGroup` packets to sparse
  three-horizon full-256 groups and bind O1-O operator choices to immutable hot
  readout specs. Validate the adapter with no target/reveal and no W52 access;
  only finalized O1C-0019/O1C-0022 may later supply efficacy-bearing packets.
- **Artifact:**
  [`capsule`](../runs/20260718_090248_O1C-0027_polyphase-sufficient-state-full256-v1/RUN.md).

## 2026-07-18 — O1C-0028 horizon-major V2 hot routing

- **Claim level:** `VALIDATION`, synthetic mechanism only.
- **Source freeze:** `17c02dfdbf56de6a81ae34700b258815bf0b7f88`.
- **Hypothesis:** a byte-exact O1C-0022-compatible full-256 packet ledger can be
  transposed into a bounded, allocation-invariant polyphase state once, after
  which O1-O may bind immutable horizon readers without replaying evidence.
- **Construction:** a pure-standard-library codec reconstructs the pinned
  O1C-0019 packet wire ABI and both normalized/int8 transports. Canonical
  horizon-major H64/H65/H96 groups enter a self-describing V2 state; two hot
  bindings and thirteen cold-operator probes exercise the routing boundary.
- **Result:** `HORIZON_MAJOR_HOT_ROUTING_PASS`; all 14 frozen gates pass. The
  primary V2 state SHA is `02837fe6...`, result commitment `ed3517f2...`, and
  eight fresh processes reproduce the same result SHA. A second formal call
  returns the verified finalized capsule without mechanism replay.
- **Bounded state/work:** 25,128-byte persistent state, 9,216-byte dense stream
  per encoding, one primary consume, zero primary reingested groups, 75 total
  consumes, 731 group updates and 2,245,632 resonator-cell updates.
- **Resources:** 0.112165 CPU seconds, 0.123936 measured mechanism wall,
  0.143779 complete-capsule seconds and 44,892,160 B / 42.8125 MiB peak RSS;
  persistent artifacts occupy 378,809 B and every resource budget passes.
- **Breadcrumb:** coordinate-major sparse replay creates artificial decay from
  ledger row order, so complete K256 ledgers must be transposed horizon-major.
  O1C-0027 V1 stays immutable; V2 freezes explicit float32 rounding and embeds
  the basis digest because this runtime exposed two allocation-dependent one-ULP
  V1 variants. Legacy and foreign state bytes require cold replay.
- **Boundary:** this contains no ChaCha20 evidence, target key, solver result or
  key signal. The real successor must use nested cross-fitting so held-out fold A
  never receives a hot reader fit from states whose upstream reader trained with
  A labels, and it must verify the authoritative O1C-0023 decision graph.
- **Artifacts:**
  [`result note`](O1C0028_HORIZON_MAJOR_HOT_ROUTING_RESULT_20260718.md),
  [`capsule`](../runs/20260718_103518_O1C-0028_horizon-major-hot-routing-full256-v1/RUN.md).

## 2026-07-18 — O1C-0029 conditional stacked-hot calibration source freeze (non-attempt)

- **Recorded:** 2026-07-18T12:56:28+02:00
- **Source freeze:** `22d417ca73c73af59c8043c456c5475ed57f66a3`.
  This is a source-only `INSTRUMENT`, conditional on the manager-authoritative
  finalized O1C-0022 publication. No O1C-0029 attempt or capsule is reserved,
  and no scientific run, result, null, key-recovery claim or signal exists.
- **Live preflight:** reports `prerequisite-pending` while O1C-0022 is absent.
  The formal call performs zero state construction, target/label science, solver
  work, entropy, sibling access, MPS or GPU work and creates no reservation.
- **Truth-safe authority:** one isolated trusted process performs the sole full
  manager verification. The parent receives only a factory-minted, path- and
  label-byte-free authority receipt plus a nonce-bound label-free packet corpus.
  Arbitrary self-hashed wire bytes cannot mint either authority. Manager-pass
  reads and the two later scientific label openings are separately committed
  and accounted.
- **Frozen lifecycle:** after readiness, 12 calibration and 4 held-out O1C-0022
  packet ledgers construct and persist all 16 owner/episode states before any
  scientific label opening. The first exact artifact-index plus `labels.bitpack`
  opening authorizes four owner-safe fits. All 4 fits and 8 held-out logit vectors
  persist before the second exact index-plus-label opening authorizes scoring.
- **Dependency boundary:** O1C-0023 is not looked up, read or used for selection;
  optional metadata stays unavailable/unknown and `consumed: false`. The full
  application/runtime closure, Python/NumPy ABI and every transitive source byte
  are pinned and freshly verified before reservation.
- **Hot/cold boundary:** O1C-0022 evidence and its 16 state constructions are
  cold. Once a state is persisted, reader weights and positive temperatures are
  hot and may change without packet replay or state mutation.
- **Verification:** 44 focused tests plus 25 subtests pass; 45 neighboring tests
  plus 12 subtests pass. Ruff, Mypy, runtime/source-closure checks, pycompile and
  `git diff --check` are clean.
- **Boundary/next:** preserve this conditional source freeze unchanged until the
  authoritative O1C-0022 capsule exists. A future activation must use the exact
  two-opening lifecycle; this source freeze itself contributes no evidence.
- **Artifacts:**
  [`design`](O1C0029_STACKED_HOT_CALIBRATION_DESIGN_20260718.md),
  [`config`](../configs/o1c29_stacked_hot_calibration_v1.json), and
  [`runner`](../src/o1_crypto_lab/o1c29_stacked_hot_calibration_run.py).

## 2026-07-18 — O1C-0030 incremental-diagonal frontier

- **Source/run identity:** source freeze
  `e7c1bf551f2abf3c00a82c46d48b021452dfd417`; finalized capsule
  `runs/20260718_134406_O1C-0030_incremental-diagonal-frontier-v1`; manifest
  SHA-256 `ed6ef945e0e05ebf3199b3526c71d70da8402cc07bd8d7c4ec6c66bed483b04e`.
- **Question:** can the cheapest label-free local lamp over the four already
  consumed O1C-0018 BUILD pools expose a transferable incremental self-ancestry
  diagonal before the authoritative packet-delta path becomes available?
- **Result:** `RETROSPECTIVE_BREADCRUMB_NO_STRONG_GATE`. Mean compression is
  `-0.680620` bit for primary, `-0.097788` for cumulative replacement,
  `+0.035626` for legacy reintegration, `+0.779642` for the deranged-confidence
  control and `-0.262728` for even common mode. Primary beats cumulative on
  `0/4` folds, and no exact key appears in any primary exact top-65,536
  frontier.
- **Post-result diagnostic boundary:** a label-opened active-row inspection
  finds `312/574` active rows and one fold reverses orientation. This was
  computed only after the formal result and is a breadcrumb, not a frozen
  pre-result selector or evidence that rescues the failed gate.
- **Interpretation:** close only this local incremental-diagonal lamp. The
  deranged control win and fold reversal argue against promoting the local
  coordinate diagonal as causal orientation; they do not close packet-level,
  temporal or ancestry-pair mechanisms.
- **Resources/lifecycle:** 7.455637 s wall, 65,748,992 B peak RSS and 168,648 B
  persistent artifacts. The run generated no pool and used zero solver branches,
  scientific entropy, sibling reads/writes, MPS or GPU calls. The finalized
  attempt is replay protected.
- **Next action:** once authoritative packet deltas exist, compare an O1-O live
  scout-to-focus re-ranker against an identical frozen one-shot policy at matched
  work. If packet features are null, move to raw antecedent/signed-pair evidence
  rather than resweeping this diagonal.
- **Artifacts:**
  [`capsule`](../runs/20260718_134406_O1C-0030_incremental-diagonal-frontier-v1/RUN.md),
  [`result note`](O1C0030_INCREMENTAL_DIAGONAL_FRONTIER_RESULT_20260718.md), and
  [`post-result diagnostic`](O1C0030_POSTRESULT_DIAGNOSTIC_20260718.json).

## 2026-07-18 — Effect-first recovery-transfer correction (non-attempt)

- **Recorded:** 2026-07-18T14:24:04+02:00.
- **Correction:** the preceding cycle put too much work into state, lifecycle and
  routing machinery before establishing a useful cipher score. Negative results
  are now treated as failed hypotheses with one do-not-repeat sentence, not as
  milestones. O1C-0030 closes its exact local-diagonal lamp; no additional value
  is assigned to the null.
- **Read-only sibling evidence:** A291/A296's fixed eight-channel causal reader
  achieved eight of eight exact strict-subset W24/W28 recoveries with `3.0821x`
  geometric domain reduction and zero control hits. A317/A321/A325's frozen
  nearest-prototype L-infinity rank operator recovered a fresh W46 residual at
  rank `77/4096`, `5.733213459` gain bits and `53.194805x` domain reduction.
  The sibling tree was not modified.
- **A291/A296 boundary:** the literal eight-channel reader cannot be reconstructed
  from cached FAPs. It requires accepted-learned-clause/conflict stage deltas at
  H1/2/4/8 and one 256-cell XOR cube; FAPs retain H64/65/96 over 256 independent
  bit x polarity actions. The only honest cached proxy, H96 derived-clause
  pressure, is negative/unstable: BUILD-LOO `-1.939277` mean bits and consumed
  DEVELOPMENT `[+1.802489,-0.794993]`. Close the proxy, not exact A296.
- **A317/A321/A325 transpose:** exact nearest-L-infinity distance and six-field
  A317 tie semantics were applied to three complete 512-action rank views with
  BUILD-only prototypes and nested BUILD-only scale fitting. BUILD-LOO is positive
  in 4/4 (`+1.113828` bits total), but consumed DEVELOPMENT is
  `[+0.147004,-1.530953]`, `-1.383949` total and 255/512 correct. Opposite sign is
  also null (`-0.057103` total). The transpose does not transfer; close it.
- **Cost:** both write-nothing cached screens use zero fresh solver branches,
  target entropy, sibling writes, MPS or GPU work. The A291 boundary/proxy screen
  takes about `0.05` seconds and reads `12,424,733` bytes.
- **Interpretation:** these are negative results. They are recorded once so the
  exact proxy/transposition is not repeated; no full key or stable bit signal was
  recovered.
- **Next:** acquire the missing A291 H1/2/4/8 raw channels directly for one fixed
  256-value byte-intervention cube while all 256 target bits remain unknown. Apply
  the sibling's frozen eight-feature scorer unchanged. Only a positive consumed-
  target screen that repeats may spend one fresh sealed all-256 target.

## 2026-07-18 — Exact A296 full256 byte-2 transfer

- **Mechanism:** the literal sibling `IdentityLearner`, cumulative H1/2/4/8
  stages, complete 256-cell XOR cube and unchanged A268/A272/A291 selected-eight
  coefficients. Key bits 16..23 form the candidate byte; all other 248 key bits
  remain free in the standard 20-round public CNF.
- **Runtime:** four complete cubes finished in `55.505`, `46.006`, `45.671` and
  `54.063` seconds. Every one of the 4,096 stages remained UNKNOWN; no target key
  or trace entered measurement.
- **Result:** consumed RFC/DEVELOPMENT ranks were `118/61/9`. With no parameter
  change, the precommitted fresh EVALUATION target ranked `230/256`.
- **Decision:** `CLOSED_NULL_DOES_NOT_GENERALIZE`. Four-target geometric rank is
  `62.129`, but exact uniform lower-tail rank-product `p=0.1766`; the fresh result
  is negative. No byte, sign, coefficient or target resweep.
- **Artifact:**
  [`A296_FULL256_BYTE2_TRANSFER_20260718.json`](A296_FULL256_BYTE2_TRANSFER_20260718.json).

## 2026-07-18 — Exact residual-backend entry boundary

- **Direct reuse finding:** A325/W46 and A526/W52 are retained exact terminal
  search engines. A325 assumes bits 46..255 are already correct; A526 assumes
  bits 52..255 are already correct. Their sibling recoveries do not produce those
  210/204 bits.
- **Current real gate:** the strongest O1C-0018 completion has `115/210` correct
  A325 complement bits and `110/204` correct A526 complement bits. It fixes 95/94
  bits incorrectly, so the true key is absent from either residual domain.
- **Action:** freeze the exact bit codec, completion hashes and public verifier;
  do not spend a W46/W52 search until the complement is exact or a tractably small
  beam contains an exact completion.
- **Artifact:**
  [`RESIDUAL_BACKEND_ENTRY_GATE_20260718.json`](RESIDUAL_BACKEND_ENTRY_GATE_20260718.json).

## O1C-0031 / O1C-0032 — Exact A448 full256 byte-3 transfer

- **Mechanism:** exact hash-frozen sibling A448 proof-antecedent top4 reader,
  A442 Borda tie backbone and frozen equal hybrid over one H1/H2/H4/H8 pass.
  Key bits 24..31 form the 256 candidates; all other 248 key bits remain free.
- **O1C-0031:** consumed RFC8439 truth `0x03` ranked `47/256` in `55.290270`
  measured seconds. This authorized exactly one unchanged consumed repeat.
- **O1C-0032:** disjoint consumed DEVELOPMENT-0000 truth `0x0f` ranked
  `239/256` in `48.297538` seconds. Its A442 baseline, proof-only reader and
  final hybrid ranked the truth `242/236/239`.
- **Decision:** `CLOSED_NOT_REPLICATED`. No fresh target, rescue fit, byte,
  coefficient, sign, horizon or operator sweep. The two-target descriptive
  ranking delta is `-0.149617` bit versus exact uniform mean log-rank.
- **Artifacts:**
  [`A448_FULL256_BYTE3_TRANSFER_20260718.json`](A448_FULL256_BYTE3_TRANSFER_20260718.json),
  [O1C-0031 capsule](../runs/20260718_174416_O1C-0031_a448-proof-byte3-full256-transfer-v1/RUN.md),
  [O1C-0032 capsule](../runs/20260718_175112_O1C-0032_a448-proof-byte3-development-repeat-v1/RUN.md).
- **Next:** transfer the next exact sibling mechanism that accepts all 256 bits
  unknown; do not rebuild A325/A526, and do not invoke them before their exact
  complement gate is satisfied.

## O1C-0033 / O1C-0034 — Exact retained A465/A469 all256 transfer

- **Mechanism:** reconstruct A460/A462/A463 switching-wavelength ranks, the
  frozen A465 cubic `(7,1,4)` Product-of-Experts and the selected A469 positive
  bucket-local correction exactly from the already-retained A448 public
  telemetry. No solver stage or target was added.
- **Result:** A465 leaves RFC/DEVELOPMENT truth ranks at `47/239`; A469 changes
  them to `56/239` in `1.068837` and `0.002521` scientific-path seconds.
- **Decision:** `CLOSED_NOT_REPLICATED`. This is negative. Do not resweep the
  A448--A469 family when the known complement is absent.
- **Artifacts:**
  [`summary`](A465_A469_FULL256_TRANSFER_20260718.md),
  [O1C-0033 capsule](../runs/20260718_180604_O1C-0033_a465-retained-two-target-full256-transfer-v1/RUN.md),
  [O1C-0034 capsule](../runs/20260718_181054_O1C-0034_a469-retained-two-target-full256-transfer-v1/RUN.md).
- **Next:** preserve A325/A526 unchanged as terminal backends. Work only on an
  attacker-valid all256 source that can satisfy their exact complement/beam gate.

## O1C-0035 — Literal A526-native completion frontier

- Exact 204-bit complement decoder added at A526's real interface: coordinates
  `52..255` are ranked; `0..51` remain the unchanged W52 residual domain.
- Four consumed O1C-0022 BUILD folds x five frozen arms x 65,536 complements ran
  in `0.832396` seconds at `45,989,888` B peak. MAP max is `118/204`; even the
  post-reveal best beam member is only `123/204`; exact complement count is `0/20`.
- **Decision:** do not launch W52 on this posterior. Retain the bridge and change
  only upstream eight-block public-stream evidence.
- **Artifact:**
  [`O1C0035_A526_NATIVE_COMPLETION_FRONTIER_RESULT_20260718.json`](O1C0035_A526_NATIVE_COMPLETION_FRONTIER_RESULT_20260718.json).

## O1C-0019 / O1C-0022 — Real full256 unary bridge execution

- **Recorded:** 2026-07-18T19:09:38+02:00.
- **O1C-0019:** the exact four-fold artifact-only BUILD-LOO reader/picker ran on
  the existing public full-round pools with all 256 held-out bits unknown. It
  completed in `2467.325471` elapsed seconds at `362528768` B peak RSS and
  finalized under manifest `d636d935...`. Classification:
  `BUILD_LOO_NO_TRANSFER`. Learned live compression is `-0.271089809` bit. The
  raw learned reader is `+0.312763538`, but its untrained twin is better at
  `+0.371233059`; learned-minus-untrained is `-0.058469521` bit.
- **O1C-0022:** the four frozen readers streamed their exact K12/K52/K128/K256
  packet deltas into the 352-byte addressed vault. It completed in `70.217948`
  elapsed seconds at `297910272` B peak RSS and finalized under manifest
  `d5ae33be...`. Classification: `CROSS_COORDINATE_DILUTION`. The int8 curve is
  `[-0.006772,-0.021457,-0.580458,-1.181837]` bits; every K256 float/sign arm is
  also negative.
- **Residual gate:** across all precommitted raw arms and all post-reveal folds,
  the maximum diagnostic complement is `120/210` for A325 and `118/204` for
  A526. Neither terminal backend can contain the true key.
- **Decision:** negative. Close the entire unary O1C-0019 packet/O1C-0022 vault
  field. Do not run O1C-0023, O1C-0025 or O1C-0029 on it and do not sweep scale,
  quantization, horizon weights or frontier size. The next paid run must add a
  genuinely new all256 evidence source and score complement/beam effect directly.
- **Artifacts:**
  [`result`](O1C0019_O1C0022_FULL256_BRIDGE_RESULT_20260718.md),
  [O1C-0019 capsule](../runs/20260718_181855_O1C-0019_full256-multiresolution-build-loo-v1/RUN.md),
  [O1C-0022 capsule](../runs/20260718_190629_O1C-0022_o1c19-causal-vault-build-loo-v1/RUN.md).

## 2026-07-18 — Effect-first direct recovery combinations (non-attempt)

- **Question:** can the retained sibling solver convert an existing O1 all256
  candidate directly into error-bit evidence before the A325/A526 residual gate?
- **Executed:** exact signed-pair proxy; deeper single-bit assumptions; full and
  one-output failed cores; inverse-round fixed-point and one-bit landscapes;
  complete-candidate contradiction neighbors; deterministic W8 relaxation cells.
- **Result:** no repeated error-bit effect. Cores are `255..256` bits, the wrong
  bit remains UNKNOWN at `262,144` conflicts, inverse rankings are chance-like,
  the frozen inverse rule loses `14` DEVELOPMENT bits, the frozen neighbor rule
  splits `-4/+6`, and W8 correlation collapses from `-0.158165` to `-0.014003`.
- **Decision:** close only these exact surfaces. Do not scale, reverse, regroup or
  wrap them in more O1/O1-O infrastructure. Keep A325/A526 unchanged and require
  a new attacker-valid error-bit source before invoking either backend.
- **Artifact:**
  [`ALL256_EFFECT_FIRST_TRANSFER_SCREENS_20260718.md`](ALL256_EFFECT_FIRST_TRANSFER_SCREENS_20260718.md).

## O1C-0036 — Eight-block public O1 at the native A526 frontier

- **Input:** 1,024 generated uniform 256-bit training keys and 128 disjoint
  read-only A448 BUILD targets. Deployment received only counter, nonce and eight
  full-round outputs; the sibling's published 210-bit complement stayed teacher-
  only.
- **Result:** `102.5/204` mean MAP, `50.2451%` aggregate accuracy,
  `-0.393341` bit mean held-out compression and `0/128` exact complements in the
  exact top-65,536 frontier. Runtime `36.541987` s; peak RSS `339,542,016` B.
- **Decision:** close this raw-output reader without width/data/epoch scaling.
  Retain O1C-0035 and move to joint relational completion, where any held-out
  entropy/rank/residual-width gain counts even before exact 256-bit recovery.
- **Artifact:**
  [`O1C0036_EIGHT_BLOCK_A526_READER_RESULT_20260718.json`](O1C0036_EIGHT_BLOCK_A526_READER_RESULT_20260718.json).

## O1C-0037 — Frozen O1 scores inside exact Full-256 CDCL

- **Hypothesis:** reversible confidence-ordered O1 key decisions reduce work in
  the unchanged exact public ChaCha20-R20 relation.
- **Result:** exact post-reveal guidance recovers and verifies the key in
  `5,065 us` with zero conflicts. The attacker-valid O1 K256 field has `117/256`
  correct signs, produces zero recovery, takes `2.123064x` internal wall time and
  matches the coordinate-shuffled K256 telemetry. One wrong hint remains UNKNOWN
  through `32,768` conflicts / `8,908,928 us`.
- **Correction:** the declared K255 residual row contains 254 correct guided bits,
  one wrong guided bit and one unguided bit because of tied minimum confidence.
  It is retained unchanged and does not answer the intended 255+1 ceiling.
- **Decision:** close key-phase-only guidance over this frozen field. Keep the
  exact adapter and move O1 decisions onto target-specific proof/relation factors.
- **Resources:** `14.513263` elapsed s; `139,853,824` B peak; 12 native calls;
  47,616 requested conflicts; zero sibling/MPS/GPU work.
- **Artifacts:**
  [`result`](O1C0037_RELATIONAL_GUIDED_SEARCH_RESULT_20260718.md) and
  [`capsule`](../runs/20260718_211056_O1C-0037_relational-guided-search-v1/RUN.md).

## O1C-0038 — Corrected exact residual completion frontier

- **Hypothesis:** the unchanged exact relation can close a nonzero O1-ordered
  residual once every supplied prefix decision is correct.
- **Result:** at 512 conflicts the complete key is recovered and publicly
  verified for residual widths `0/1/2/4/8`. Width eight takes `89` conflicts and
  `135,441 us`. Width nine remains UNKNOWN at `512/2,048/8,192/32,768`
  conflicts; width 16 is UNKNOWN at 512.
- **Boundary:** every supplied prefix sign is built from post-reveal truth. This
  is an exact decoder ceiling and contributes zero attacker-valid recovered bits.
- **Decision:** retain the eight-bit completion zone as a concrete target. The
  next run must reduce joint/effective width with attacker-computable signed
  proof/relation factors, not another unary confidence or conflict-budget sweep.
- **Resources:** `11.494730` elapsed s; `139,575,296` B peak; 10 native calls;
  46,592 requested conflicts; zero sibling/MPS/GPU work.
- **Artifacts:**
  [`result`](O1C0038_EXACT_RESIDUAL_COMPLETION_RESULT_20260718.md) and
  [`capsule`](../runs/20260718_212009_O1C-0038_exact-residual-completion-v1/RUN.md).

## O1C-0039 — Attacker-valid proof-clause relation transfer

- **Recorded:** 2026-07-18T22:02:17+02:00.
- **Hypothesis:** the BUILD-selected H16 signed clause-occurrence contrast retains
  target-specific key-to-internal relation orientation on unseen full-round keys.
- **Result:** supported at relation level on both DEVELOPMENT targets: `238/432`
  (`55.0926%`) and `159/279` (`56.9892%`), pooled `397/711` (`55.8368%`).
  Pooled key-rotated and factor-rotated controls are `52.8833%` and `49.5077%`.
- **Boundary:** fields, controls, residual coordinates and Full-256 search outputs
  froze before labels. The current factor injector recovered `0` Full-256 keys;
  the explicit post-reveal residual-9 arms also recovered `0`. Classification:
  `RELATION_TRANSFER_ONLY`, not entropy removal or a ChaCha break.
- **Resources:** `12.202150` elapsed s; `142,262,272` B peak; 1,024 paired
  branches; 18 exact-solver calls; zero sibling/MPS/GPU work.
- **Decision:** preserve H16/`|J|=0.5` unchanged. Test whether the aggregate field
  ranks true forward executions above decoys, then make it live/reversible only
  on a positive rank result; otherwise move to signed antecedent-chain factors.
- **Artifacts:**
  [`result`](O1C0039_PROOF_CLAUSE_RELATION_TRANSFER_RESULT_20260718.md) and
  [`capsule`](../runs/20260718_220217_O1C-0039_proof-clause-relation-v1/RUN.md).

## O1C-0040 — Complete-candidate relation rank diagnostic

- **Recorded:** 2026-07-18T22:22:55+02:00.
- **Hypothesis:** O1C-0039's transferred occurrence edges jointly rank the true
  forward execution, raw or after one fixed structural-surprise correction.
- **Result:** refuted. Raw primary ranks are `1905/4097` and `2292/4097`;
  surprise ranks are `1078/4097` and `1461/4097`. Primary geometric surprise
  rank fraction is `30.6315%`, versus `5.1927%` for key rotation.
- **Boundary:** consumed post-reveal targets; all 8,192 decoys, forward wires,
  weights and score vectors froze before the runner reread truth. Zero recovered
  bits, entropy reduction or recovery claim.
- **Resources:** `3.981557` elapsed s; `101,466,112` B peak; 8,194 candidate
  forward evaluations; zero solver/sibling/MPS/GPU work.
- **Decision:** close H16 clause-occurrence scoring and its single surprise arm.
  Move to branch-exclusive signed antecedent-chain factors without a sweep.
- **Artifacts:**
  [`result`](O1C0040_RELATION_CANDIDATE_RANK_RESULT_20260718.md) and
  [`capsule`](../runs/20260718_222255_O1C-0040_relation-candidate-rank-v1/RUN.md).

## O1C-0041 — Branch-exclusive antecedent-chain candidate rank

- **Recorded:** 2026-07-18T22:55:50+02:00.
- **Hypothesis:** exact branch-exclusive proof-chain identity preserves
  target-specific joint information erased by terminal clause occurrence.
- **Result:** strict BUILD unanimity selects nothing (`[-1,-1,-1,+1]`), while
  the separately frozen BUILD rank-product selects global orientation `-1`.
  DEVELOPMENT truth ranks are `80/4097` and `998/4097`; geometric primary is
  `6.8967%`, versus key rotation `27.0187%` and factor rotation `16.2556%`.
- **Boundary:** all six keys were already consumed; DEVELOPMENT scores and the
  BUILD-selected orientation froze before the label artifact reread. This is a
  retrospective joint-rank signal, not fresh transfer or recovery.
- **Resources:** `31.551941` elapsed s; `131,629,056` B peak; 3,072 native H16
  branches; 24,582 complete forward evaluations; zero sibling/MPS/GPU work.
- **Decision:** freeze extractor, unit weights, `-1` orientation and controls;
  run exactly one fresh O1C-0042 target before live-CDCL integration.
- **Artifacts:**
  [`result`](O1C0041_ANTECEDENT_CHAIN_RANK_RESULT_20260718.md) and
  [`capsule`](../runs/20260718_225550_O1C-0041_antecedent-chain-rank-v1/RUN.md).

## O1C-0042 — One-shot fresh antecedent-chain rank replication

- **Recorded:** 2026-07-18T23:04:37+02:00.
- **Hypothesis:** O1C-0041's exact H16 unique-leaf reader and global `-1`
  orientation transfer to one newly sealed Full-256 key.
- **Result:** not replicated. Primary ranks `1371/4097` (`33.46%`), narrowly
  ahead of key rotation `1399/4097` and factor rotation `3385/4097`, but outside
  the frozen best-quarter gate.
- **Boundary:** exactly one `os.urandom` call; public relation and commitment only
  until all candidate/score hashes froze and a reveal receipt opened the key.
- **Resources:** `7.435433` elapsed s; `131,579,904` B peak; 512 H16 branches;
  4,097 forward evaluations; zero sibling/MPS/GPU work.
- **Decision:** no retry or tune. Close unique-leaf summation and retain ordered
  direct-parent role plus candidate-relative clause criticality next.
- **Artifacts:**
  [`result`](O1C0042_FRESH_ANTECEDENT_CHAIN_RANK_RESULT_20260718.md) and
  [`capsule`](../runs/20260718_230437_O1C-0042_fresh-antecedent-chain-rank-v1/RUN.md).

## O1C-0043 — Ordered parent-role criticality joint rank

- **Recorded:** 2026-07-18T23:34:58+02:00.
- **Hypothesis:** exact RUP parent role and original functional-clause criticality
  retain the causal candidate information erased by unordered leaf union.
- **Result:** passed on consumed keys. DEVELOPMENT ranks are `5/4097` and
  `91/4097`, geometric `0.52%` versus best control `38.52%`. The conditional
  unchanged O1C-0042 repeat ranks `141/4097` versus controls `3623/3475`.
- **Boundary:** 15 weights fit only from four BUILD truths; all Development and
  repeat scores freeze before label parsing; public units excluded; zero fresh
  targets and no exact recovery claim.
- **Resources:** `63.609326` s; `183,795,712` B peak; 3,584 H16 branches; 28,679
  forward evaluations; 571,189-byte capsule.
- **Decision:** freeze exactly one fresh replication. No channel, horizon, sign,
  weight, panel or rotation adjustment.
- **Artifacts:**
  [`result`](O1C0043_PARENT_CRITICALITY_RANK_RESULT_20260718.md) and
  [`capsule`](../runs/20260718_233458_O1C-0043_parent-criticality-rank-v1/RUN.md).

## O1C-0044 — One-shot fresh parent-criticality transfer

- **Recorded:** 2026-07-18T23:42:33+02:00.
- **Hypothesis:** the exact O1C-0043 causal reader transfers joint rank to one
  newly sealed uniform Full-256 key.
- **Result:** passed. Primary `54/4097` (`1.318%`, z `+2.325`) versus key rotation
  `3567/4097` and clause rotation `2972/4097`.
- **Boundary:** reader weight hash `c4149a...` loaded without refit; exactly one
  entropy call; all candidate/score hashes freeze before reveal; key independently
  verifies; no exact recovery claim.
- **Resources:** `11.095178` s; `142,262,272` B peak; 512 H16 branches; 4,097
  forward evaluations; 284,774-byte capsule.
- **Decision:** no second rank panel. Inject the unchanged factors into existing
  exact search and measure matched work, time-to-hit and effective residual width.
- **Artifacts:**
  [`result`](O1C0044_FRESH_PARENT_CRITICALITY_RANK_RESULT_20260718.md) and
  [`capsule`](../runs/20260718_234233_O1C-0044_fresh-parent-criticality-rank-v1/RUN.md).

## O1C-0045 — Lossless parent-criticality live search

- **Recorded:** 2026-07-19T00:10:05+02:00.
- **Hypothesis:** the prospectively transferred rank-54 reader reduces exact
  search work when compiled into reversible local conditional decisions.
- **Result:** mixed. Full-256 has zero hits at 512 conflicts. Internal residual 9
  is UNKNOWN; primary verifies the exact key in 281 conflicts, but key/clause
  rotations also verify in 69/129. All arms recover residual 8.
- **Boundary:** exact score error at most `1.25e-14`; no refit; Full-256 search
  precedes reveal; residual prefixes are explicit post-reveal conditions; zero
  fresh targets.
- **Resources:** `17.290067` s; `130,269,184` B peak; 12 native calls; 6,144
  requested conflicts; 4,097 forward evaluations; zero sibling/MPS/GPU.
- **Decision:** preserve reader/factors. The all-variable greedy scheduler is
  closed; rerun the consumed boundary with internal variables observed but only
  key variables externally decided.
- **Artifacts:**
  [`result`](O1C0045_CRITICALITY_LIVE_SEARCH_RESULT_20260718.md) and
  [`capsule`](../runs/20260719_001005_O1C-0045_criticality-live-search-v1/RUN.md).

## O1C-0046 — Key-only parent-criticality search

- **Recorded:** 2026-07-19T00:24:50+02:00.
- **Hypothesis:** observing the complete factor trail while externally deciding
  only designated key coordinates preserves O1C-0044's primary orientation and
  removes generic internal-variable competition.
- **Result:** partial mechanism improvement without primary margin. Full-256 has
  zero hits at 512 conflicts. Primary verifies residual 8/9 in 43/87 conflicts,
  down from O1C-0045's 152/281, but the matched clause rotation verifies them in
  22/46. Internal remains UNKNOWN at width 9.
- **Boundary:** O1C-0045 potential bytes, target, residual sets, seed and work cap
  unchanged; all potential variables observed; exactly 126 key variables
  externally eligible; Full-256 rows precede reveal; residual rows are explicit
  post-reveal ceilings; zero fresh targets.
- **Resources:** `7.767220` s; `122,552,320` B peak; 12 native calls; 6,144
  requested conflicts; 35,478 persistent bytes; zero sibling/MPS/GPU.
- **Decision:** close greedy marginal branching in both all-variable and key-only
  forms. Preserve the global O1C-0044 score for bounded best-first key prefixes or
  score-aware factor activation; do not refit or raise the budget first.
- **Artifacts:**
  [`result`](O1C0046_KEY_ONLY_CRITICALITY_SEARCH_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_002450_O1C-0046_key-only-criticality-search-v1/RUN.md).

## O1C-0047 — Global criticality residual beam

- **Recorded:** 2026-07-19T00:40:19+02:00.
- **Hypothesis:** the prospectively transferred criticality signal is global over
  coordinated complete assignments and survives exhaustive residual ranking even
  though one-variable search schedulers erase it.
- **Result:** passed as a post-reveal ceiling. Primary truth ranks W8 `1/256`,
  W12 `5/4096` and W16 `50/65536`; W16 rotations rank `60592/65536` and
  `43059/65536`. The primary top-256 contains exactly one public-output match,
  the independently verified consumed key at rank 50; rotated beams contain none.
- **Boundary:** 240 truth-key complement bits define the W16 cube. Every member is
  a complete 256-bit forward execution, but this is not attacker-valid Full-256
  recovery. Reader/potential bytes and support order are unchanged; zero fresh
  targets.
- **Resources:** `67.546893` s; `89,325,568` B peak; 65,536 forward evaluations;
  196,608 scores; 769 public verifications; zero sibling/MPS/GPU.
- **Decision:** preserve complete-state ordering and build only a soft reversible
  pairwise key-group/max-envelope scheduler. Do not hard-code a truth or decoy-
  maximum prefix; require matched Full-256/control work before promotion.
- **Artifacts:**
  [`result`](O1C0047_GLOBAL_CRITICALITY_RESIDUAL_BEAM_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_004019_O1C-0047_global-criticality-residual-beam-v1/RUN.md).

## APPLE-VIEW-0001 — Public fixed-point and output-fitness descent

- **Recorded:** 2026-07-19, isolated parallel track.
- **Hypothesis:** treating ChaCha as 16 coupled 32-bit odometers exposes key
  direction through the public feed-forward fixed point or output-Hamming fitness.
- **Result:** negative. Across 32 deterministic Full-256 targets, holdout
  projection gains `-0.484` key bits, one-flip landscape AUC is `0.50572`,
  direction accuracy `0.49854`, and exact recoveries are zero.
- **Breadcrumb:** projection chains reduce output error by 23.906 bits and
  coordinate descent by 33.0 bits while key distance remains random. Public
  output improvement is therefore not a key-proximity surrogate.
- **Resources:** `10.478` s wall, `10.425` s CPU, `43.43 MB` peak; 21,108
  20-round core evaluations; zero MPS/GPU.
- **Decision:** close this fixed-point/local-output-fitness direction; do not
  scale target count, descent depth or restart count.
- **Artifact:** [`isolated result`](apple_view/apple_view_result.md), commit
  `dba4143c73aa84559e6b0466ca6cc232500c5fe9`.

## APPLE-VIEW-0002 — Independent-carry quotient

- **Recorded:** 2026-07-19, isolated parallel track.
- **Hypothesis:** lifting every modular addition into XOR plus nuisance carries
  and quotienting the carry columns leaves exact public linear key parities.
- **Result:** negative on eight deterministic Full-256 targets. Primary carry
  rank is `512`, exact key-information rank is `0`, and exact recoveries are
  `0/8`. Every individual double-round carry group already spans all 512 output
  dimensions; all `8,192/8,192` exact lifted equations validate.
- **Resources:** `5.851181` s wall, `5.788550` s CPU, `34,553,856` B peak RSS;
  zero network, sibling, MPS or GPU work.
- **Decision:** close independently free carries. If resumed, substitute the real
  majority recurrence globally by carry depth and measure exact domain pruning.
- **Artifact:** [`isolated result`](apple_view_2/apple_view_2_report.md), commit
  `b3c0400999c86d2ce078aa3c06e517e6ff536916`.

## O1C-0048 — Soft pair-envelope search

- **Recorded:** 2026-07-19T01:46:25+02:00.
- **Hypothesis:** coordinated global max-envelope decisions over frozen key pairs
  preserve O1C-0047's complete-state orientation better than greedy unary
  marginals.
- **Protocol:** primary plan compiled once before reveal; 63 disjoint pairs over
  126 key coordinates, with transformed matched controls. Four public Full-256
  calls precede attacker freeze and reveal; four arms then run on residual widths
  8 and 9. Fixed work is 12 calls and 6,144 requested conflicts.
- **Result:** `PAIR_ENVELOPE_NO_STRICT_PRIMARY_GAIN`. Full-256 is unresolved in
  all arms. Exact maxima internal/primary/key/clause are `8/9/9/9`. Conflicts are
  W8 `217/75/195/89` and W9 `UNKNOWN/155/331/167`. Every SAT row is the exact
  publicly verified truth key and honors its truth-fixed prefix.
- **Gate:** failed as frozen. The largest width recovered by every arm is 8, but
  the arm frontiers are untied, so the all-arm conflict tier cannot pass.
- **Breadcrumb:** primary nevertheless beats every comparator pairwise: internal
  by width, and both rotations by conflicts at W9. This is a post-result
  diagnostic, not a retroactive gate pass. Static pair envelopes restore
  specificity but cost more absolute work than O1C-0046's unary primary.
- **Resources:** `9.362067` s, `128,122,880` B peak, 12 calls, 6,144 requested
  conflicts, `50,256` persistent B; zero fresh/sibling/MPS/GPU.
- **Decision:** close this exact disjoint-pair adapter. Next use bounded live
  propagation/backtrack credit to select group operators, with O1C-0048 frozen as
  baseline and a prospectively defined per-comparator lexicographic gate.
- **Artifacts:**
  [`result`](O1C0048_PAIR_ENVELOPE_SEARCH_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_014625_O1C-0048_pair-envelope-search-v1/RUN.md).

## APPLE-VIEW-0003 — Global carry-depth filter

- **Recorded:** 2026-07-19, isolated parallel track.
- **Hypothesis:** restoring the real carry-majority recurrence uniformly from
  low to high bit positions across every ChaCha addition exposes a cheap
  determined-output filter for complete wrong Full256 keys.
- **Result:** negative. Across 32 output-independent wrong keys, depths `0..30`
  determine zero final output bits and reject `0/32`; depth `31` determines all
  512 bits and rejects `32/32`, which is ordinary complete evaluation. Exact
  recovery and claimed entropy reduction are zero.
- **Boundary:** the strong three-valued evaluator is sound for rejection but
  deliberately discards correlations among unknown carries. The null closes
  forward-only bitwise carry-depth truncation, not carry structure in general.
- **Resources:** `13.291865` s wall, `13.232632` s CPU, `27,295,744` B peak;
  1,056 abstract blocks and 5,499,648 exact carry recurrences; zero sibling,
  network, MPS or GPU work.
- **Decision:** do not enlarge the probe panel or repeat the depth ladder. A new
  carry test must preserve correlations or propagate constraints from both the
  candidate input and public output.
- **Artifact:** [`isolated result`](apple_view_3/apple_view_3_report.md).

## APPLE-VIEW-0004 — Bidirectional partial-carry propagation

- **Recorded:** 2026-07-19T02:30:48+02:00, isolated parallel track.
- **Hypothesis:** exact generalized arc consistency from both a complete probe
  key and the public output rejects wrong keys before every carry recurrence is
  restored.
- **Result:** negative at the frozen gate. Depths 24/28/29/30 reject `0/4`
  probes; depth 31 rejects `4/4` and is the complete relation. At depth 30 the
  output nevertheless infers 3,720–3,850 variables beyond the 770 fixed inputs.
- **Boundary:** one unconstrained `c31` per each of 336 additions keeps every
  wrong probe locally consistent. Truth never conflicts and completes at d31.
- **Resources:** 18.124440 s wall, 18.020902 s CPU, 87,867,392 B peak; one CPU
  process, no solver branching, sibling, network, MPS or GPU work.
- **Decision:** close deeper local propagation. Test whether a sparse subset of
  the 336 missing carry identities forms a much smaller rejection certificate.
- **Artifact:** [`isolated result`](apple_view_4/apple_view_4_report.md), commit
  `6afbe22`.

## O1C-0049 — Bounded online pair-credit screen

- **Recorded:** 2026-07-19T02:37:28+02:00.
- **Hypothesis:** a 630-byte target-time state over O1C-0048's frozen 63 groups
  reduces absolute exact-search work using only assignment, propagation,
  conflict and backtrack events.
- **Result:** `ONLINE_PAIR_CREDIT_NO_ABSOLUTE_PRIMARY_GAIN`. Full-256 remains
  unresolved with the exact static telemetry `513` conflicts / `10,802`
  decisions. Online W8/W9 improve `75/155 → 65/128`, but W10 regresses
  `310 → 320`; both recover the exact key, so the registered gate fails.
- **Mechanism boundary:** all 3,301 Full-256 tickets close on `Advance`, before
  any of the solver's 590 later backtracks. Ticket conflict/backtrack deltas are
  zero and 62/63 group credits collapse to 424.
- **Resources:** 7.952809 s, 66,043,904 B peak, five calls, 2,560 requested
  conflicts; zero fresh/sibling/MPS/GPU.
- **Decision:** close this exact short-ticket equation. Change only the causal
  horizon: retain a bounded eligibility trace until later backtracks can credit
  the pair decisions they actually undo.
- **Artifacts:**
  [`result`](O1C0049_ONLINE_PAIR_CREDIT_SCREEN_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_023728_O1C-0049_online-pair-credit-screen-v1/RUN.md).

## APPLE-VIEW-0005 — Sparse high-carry conflict certificates

- **Recorded:** 2026-07-19T02:55:37+02:00, isolated parallel track.
- **Hypothesis:** the 336 missing depth-30 `c31` majority identities are not all
  required simultaneously; a sparse joined subset can reject a complete wrong
  Full-256 candidate exactly.
- **Result:** positive on the fixed four-probe matrix. All 20 strategy×probe runs
  conflict exactly. Reason-DAG slices independently replay conflict with
  `250–265/336` identities; best is 250, omitting 86. Four slices use at most
  252. All five true-key controls complete consistently with all identities.
- **Boundary:** this filters supplied complete candidates; it generates no key,
  recovers zero bits and claims no global entropy reduction.
- **Resources:** 30.812515 s wall, 30.686913 s CPU, 56,573,952 B peak; no CDCL,
  branching, sibling, network, MPS or GPU work.
- **Decision:** immediate propagation gain is weak/tie-degenerate. Stream exact
  proof participation across BUILD targets into a bounded identity state and
  freeze its order before held-out evaluation.
- **Artifact:** [`isolated result`](apple_view_5/apple_view_5_report.md), commit
  `93d7fd7`.

## O1C-0050 — Delayed trail-owner pair credit

- **Recorded:** 2026-07-19T03:06:57+02:00.
- **Hypothesis:** keeping pair-member eligibility until the solver actually
  removes its decision level fixes O1C-0049's premature uniform credit.
- **Protocol:** one post-reveal exact W10 primary call at 512 conflicts against
  the frozen static value 310. Pass requires the exact key in fewer conflicts;
  telemetry and wall cannot pass.
- **Result:** `DELAYED_PAIR_CREDIT_STRICT_W10_GAIN`; exact key in 302 conflicts
  and 307 decisions versus static 310/315. The 1,134-byte state records 302
  conflict-owner undos, seven nonzero group credits and zero assignment or
  propagation reward.
- **Resources:** 4.558947 s, 64,356,352 B peak, one call/512 requested conflicts;
  zero fresh/sibling/MPS/GPU.
- **Decision:** run unchanged delayed primary once at W11. Exact completion earns
  matched W11 controls and Full-256; failure closes this scheduler.
- **Artifacts:**
  [`result`](O1C0050_DELAYED_PAIR_CREDIT_SCREEN_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_030657_O1C-0050_delayed-pair-credit-screen-v1/RUN.md).

## O1C-0051 — Delayed pair-credit W11 promotion

- **Recorded:** 2026-07-19T03:32:57+02:00.
- **Hypothesis:** the unchanged O1C-0050 delayed owner rule expands exact
  completion from W10 to W11 at the same 512-conflict cap.
- **Protocol:** run delayed primary W11 first and require an exact publicly
  verified truth key honoring the 245-bit prefix. Only a pass authorizes static
  primary, both rotations and three Full256 calls.
- **Result:** `DELAYED_PAIR_CREDIT_NO_EXACT_W11_CLOSE`. The sole call is
  `UNKNOWN` at 512 conflicts, 513 decisions and 11,983,327 propagations. The
  gate fails; all six follow-ups are skipped.
- **Boundary:** consumed post-reveal ceiling, one call/512 requested conflicts;
  telemetry and wall cannot pass; zero fresh/sibling/MPS/GPU work.
- **Mechanism localization:** after bit 177 joins the residual, conflict-owner
  undos flip from `(143,144)` `227→1` and `(59,60)` `55→382`. Scalar unary
  group credit is context/action blind: all four pair masks share one credit and
  502/513 decisions repeat. This does not validate a replacement.
- **Resources:** 5.6889655 s wall, 128,335,872 B peak RSS.
- **Decision:** close delayed unary credit on these fixed pairs. Test only a
  bounded context/action-conditioned state at unchanged groups and cap, beginning
  with `4×63` per-pattern credits; do not sweep weights or assume static edges.
- **Artifacts:**
  [`result`](O1C0051_DELAYED_PAIR_CREDIT_PROMOTION_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_033251_O1C-0051_delayed-pair-credit-promotion-v1/RUN.md).

## O1C-0052 — Exact pattern-action credit screen

- **Recorded:** 2026-07-19T04:02:47+02:00.
- **Hypothesis:** separating the four masks within each frozen pair repairs
  O1C-0051's action/polarity aliasing and closes W11 at the same cap.
- **Protocol:** one pattern-primary W11 call first, same 63 groups, seed 0 and
  512-conflict cap. Exact public/truth/prefix verification alone authorizes the
  six static/rotation/Full256 follow-ups.
- **Result:** `PATTERN_ACTION_CREDIT_NO_EXACT_W11_CLOSE`; `UNKNOWN` at 512
  conflicts, 513 decisions and 12,066,879 propagations. All six follow-ups are
  skipped. The state is exactly 2,646 bytes.
- **Mechanism localization:** 162/448 credit-modulated selections are reordered
  and 18 action cells across seven groups differentiate, but repeated decisions
  remain `502/513`. Every visited cell is penalized. `(59,60)` cycles masks
  `00/01/10/11` with 48/50/48/51 conflict-owner undos; six of eight active
  groups also penalize their true mask in the post-result diagnostic.
- **Resources:** 5.098155667 s wall, 128,303,104 B peak RSS, one call/512
  requested conflicts; zero fresh/sibling/MPS/GPU.
- **Decision:** close negative-only exact-mask credit without a rescue sweep.
  Reuse the state once with positive support only for the deepest action that
  survives a conflict backjump. Failure then moves to exact proof attribution.
- **Artifacts:**
  [`result`](O1C0052_PATTERN_CREDIT_SCREEN_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_040242_O1C-0052_pattern-action-credit-screen-v1/RUN.md).

## O1C-0053 — Deepest-survivor support screen

- **Recorded:** 2026-07-19T04:38:53+02:00.
- **Hypothesis:** one positive `+32` update to the deepest externally owned
  `(group,mask)` action surviving each conflict backjump identifies the retained
  causal frontier and closes W11 at the unchanged cap.
- **Protocol:** one survivor-primary W11 call first, same 63 groups, seed 0,
  512-conflict cap and 2,646-byte action/owner layout. Exact public/truth/prefix
  verification alone authorizes the six static/rotation/Full256 follow-ups.
- **Result:** `SURVIVOR_SUPPORT_NO_EXACT_W11_CLOSE`; `UNKNOWN` at 512 conflicts,
  513 decisions and 12,068,568 propagations. The exact gate fails after one call,
  so all six follow-ups are skipped.
- **Mechanism localization:** every conflict backjump finds a survivor and emits
  exactly one support update: 512 updates / 16,384 units. The update reorders 111
  actions but differentiates only two groups; 502/513 decisions still repeat.
  The proxy is active but too coarse to expand the frontier.
- **Post-result truth diagnostic:** the true mask is supported/top in 4/8 active
  groups and receives 9,472/16,384 support units. This consumed-target view did
  not close W11 and is not fresh evidence; it points to exact antecedent credit,
  not a `+32` or group/cap tuning sweep.
- **Resources:** 5.326337459 s wall, 127,893,504 B peak RSS, one call/512
  requested conflicts; zero fresh/sibling/MPS/GPU.
- **Decision:** refute H-DEEPEST-SURVIVOR-SUPPORT-062 and close trail survival as
  a causal proxy. Next instrument exact learned-clause/first-UIP antecedent
  membership at the conflict boundary. The parallel global-prefix path is
  measured separately by O1C-0054 below.
- **Artifact:** [`result`](O1C0053_DEEPEST_SURVIVOR_SUPPORT_SCREEN_RESULT_20260719.md);
  authoritative JSON SHA-256
  `ab616087ec4aaf5862dbda0b0139146ea845b9a1cbe3cff0881e9a596e00f16a`, source
  freeze `0b89887f961f50fced087a987a6a2c4fb2122b18`.

## O1C-0054 — Global factor-bound screen

- **Recorded:** 2026-07-19T05:23:48+02:00.
- **Hypothesis:** an admissible sum of independent conditional factor maxima can
  retain O1C-0047's coordinated complete-state signal while a width-256 beam
  assigns all 128 key pairs from public data alone.
- **Protocol:** unconditional public-only Full256 first, before any reveal read;
  one consumed post-reveal W11 best-first diagnostic second. Frozen primary
  field, O1C-0048 pair order plus ascending completion pairs, no rotations,
  sweeps, tuning, native solver, fresh target, sibling, GPU or MPS work.
- **Result:** `GLOBAL_FACTOR_BOUND_NO_FULL256_W11_BOUND_FAILURE`. Full256 expands
  31,829 parents / 127,316 children, forward-scores and verifies 256 complete
  keys in 1.497645500 s and recovers none. After reveal, truth first leaves the
  beam at stage 5 on pair `(9,10)`; final top/minimum Hamming is `120/116`.
- **W11 localization:** the queue stops at 1,024 unscored pops, 2,020 child-bound
  evaluations and 14 forward evaluations with zero certified leaves. Exact W12
  truth rank 5 is therefore not preserved by the factorwise envelope.
- **State/resources:** 24,624 B logical mutable Full256 beam state; 1,026,688 B
  prefix history recorded separately as telemetry. Total 2.732336917 s wall,
  2.704926 s CPU, 88,031,232 B peak RSS and 270 forward/public verifications.
- **Decision:** refute the global separable factor-bound hypothesis. Independent
  local maxima are mutually incompatible and erase joint score geometry. Close
  without width, pair-order, cap or bound-scale tuning; exact learned-clause
  membership remains the active causal successor.
- **Artifacts:** [`result`](O1C0054_GLOBAL_FACTOR_BOUND_SCREEN_RESULT_20260719.md)
  and [`capsule`](../runs/20260719_052346_O1C-0054_global-factor-bound-screen-v1/RUN.md);
  authoritative JSON SHA-256
  `91aa42c2b036a5709f0f093e091c017c568aea459098dd238800cea87d9c32d5`, source
  freeze `2a63a749b5d0f92280a750ca79218ab841f2037a`.

## O1C-0055 — Exact learned-clause all-member credit screen

- **Recorded:** 2026-07-19T05:37:08+02:00.
- **Protocol:** one post-reveal primary W11 call at seed 0/512 conflicts. Exact
  minimized clause literals match only opposite-sign live decision owners;
  every distinct represented `(group,mask)` receives `-32`.
- **Result:** `UNKNOWN` at 512 conflicts, 513 decisions and 12,083,477
  propagations. All 512 clauses match; 43,483 literals yield 2,684 owner members,
  2,057 per-clause cell penalties and 65,824 units. Only 18 unique cells/seven
  groups differentiate, with 167 reorders and 502 repeated decisions.
- **Comparison:** O1C-0052 also touches 18 cells/seven groups, reorders 162 and
  uses 12,066,879 propagations. Exact membership is active, but all-member
  negative blame reproduces the diffuse prior boundary.
- **Consumed truth diagnostic:** true masks are penalized in 6/8 active groups,
  total `-17,568`, top/tied-top in 2/8 with ranks `1:2,2:1,3:2,4:3`. This is
  post-result localization, not fresh evidence.
- **Resources:** 4.951483084 s wall, 2.024342 s parent CPU, 2.654086 s child CPU,
  127,057,920 B peak and exactly 2,662 B state.
- **Decision:** refute all-member `-32` exact membership without tuning. Average
  fan-out is 5.24 owners/4.02 cells per conflict; select one deepest/current-
  level exact clause member next.
- **Artifacts:** [`result`](O1C0055_LEARNED_CLAUSE_CREDIT_SCREEN_RESULT_20260719.md)
  and [`capsule`](../runs/20260719_053703_O1C-0055_learned-clause-credit-screen-v1/RUN.md);
  authoritative JSON SHA-256
  `569b9770a690357b64dcfc44bce79b1a7eedb1f9688e5c03ad6f185b50adc9b8`, source
  freeze `8d7aa3d6053356ab7c5b95661df6548697505959`.

## APPLE-VIEW-0006 — Held-out streaming proof-credit transfer

- **Recorded:** 2026-07-19T03:11:06+02:00, isolated parallel track.
- **Hypothesis:** exact `c31` identities that repeatedly participate in BUILD
  conflict proofs transfer through a bounded target-independent addressed state
  into a better held-out candidate-filter order.
- **Protocol:** three BUILD targets × two wrong probes × three exact proof
  collectors emit 4,603 identity events into one 1,346-byte saturating
  frequency/recency state. State and order freeze before two disjoint held-out
  targets × two probes. Learned order is always scored first with zero held-out
  feedback; all truth controls run only after every wrong-candidate pass.
- **Result:** split. Raw scheduling loses: learned needs 317 switches on every
  probe, total `1,268`, versus final→early `1,031`. Exact reason-DAG certificates
  nevertheless transfer smaller on all four held-out cases:
  `248/248/251/250` versus best fixed structural `251/252/257/255`, aggregate
  `997` versus `1,015`; immediate-public aggregate is `1,013`. Every certificate
  replays exactly, all 24 strategy×probe runs reject and all truth controls
  complete.
- **Boundary:** this is held-out exact certificate compression, not an improved
  first-conflict scheduler, key generation, recovered key bit or entropy claim.
- **Resources:** 64.317798 s wall, 64.166830 s CPU, 62,226,432 B peak; one CPU
  process, no CDCL branching, sibling, network, MPS or GPU work.
- **Decision:** close unary frequency/recency scheduling. Preserve its proof-core
  transfer and test proof-edge/predecessor credit only if the next gate requires
  a raw held-out first-conflict win.
- **Artifact:** [`isolated result`](apple_view_6/apple_view_6_report.md), commit
  `6d12d6d`.

## APPLE-VIEW-0007 — Held-out proof-DAG predecessor transfer

- **Recorded:** 2026-07-19T03:37:23+02:00, isolated parallel track.
- **Hypothesis:** a bounded target-independent proof-DAG edge state plus one
  static strongest-predecessor reader preserves conflict-closing sequence that
  APPLE-VIEW-0006 unary membership discards.
- **Protocol:** the exact APPLE6 split, Full20 circuit, probes, collectors and
  fixed comparators are reused. Eighteen independently replayed BUILD proofs
  stream 4,189 canonical predecessor-edge events, 414 roots and 18 terminals
  into one 113,570-byte saturating state. State and order freeze before two
  disjoint EVAL targets × two probes; edge order is always scored first, with
  zero held-out updates or EVAL-visible design choice. The embedded APPLE6 unary
  order reproduces its exact hash and result.
- **Result:** hard raw gate fails: edge `1,340` > unary `1,268` > final→early
  `1,031` total first-conflict switches. Edge needs 335 switches on every probe.
  Its replayed certificate total `1,003` beats fixed `1,015` but loses unary
  `997`; certificate-only gain was prospectively forbidden from passing. All 28
  wrong strategy×probe passes reject exactly, every proof replays, every truth
  control completes and frozen state is unchanged.
- **Boundary:** refute H-APPLE-PROOF-EDGE-060 for this static/global
  strongest-predecessor reader. Identity 11 is a root in 12 BUILD proofs but has
  zero incident edge support and lands at position 335; a path without
  first-class start/context credit schedules its closing requirement last.
- **Resources:** 84.397724 s wall, 83.777569 s CPU, 68,321,280 B peak;
  113,570 B frozen state, one CPU process, no CDCL branching, sibling, network,
  MPS or GPU work.
- **Decision:** close without root-weight, threshold, traversal or EVAL rescue
  sweep. Preserve only the convergence with O1C-0051: static/global relations
  are context-blind, so the active successor is live action-conditioned credit
  H-CONTEXT-ACTION-CREDIT-061 rather than another Apple reader.
- **Artifact:** [`isolated result`](apple_view_7/apple_view_7_report.md), commit
  `87ead9e`.

## O1C-0056 — Exact learned-clause one-role credit screen

- **Recorded:** 2026-07-19T06:17:16+02:00.
- **Protocol:** one post-reveal primary W11 call at seed 0/512 conflicts. Each
  exact learned clause selects one opposite-sign live external-decision owner:
  greatest owner level, then group/member order. The selected action receives
  exactly one fixed `-32` update in the unchanged 2,662-byte state.
- **Result:** `CLAUSE_ROLE_CREDIT_MEMBERSHIP_NO_EXACT_W11_CLOSE`; `UNKNOWN` at
  512 conflicts/513 decisions/12,013,641 propagations. All 512 clauses have
  membership and select one current-level role. Of 2,662 matched members, 2,150
  are discarded; 508 clauses are multi-member, with zero below-current
  selections and zero deepest-level ties. The 512 updates total 16,384 units;
  18 persistent cells/seven groups differentiate, 142 actions reorder and
  502/513 decisions repeat.
- **Comparison:** versus O1C-0055 all-member credit, conflicts and decisions are
  unchanged, propagations fall by 69,836, reorderings by 25 and selected credit
  updates from 2,057 to 512. Native wall rises from 1.590827 s to 1.928103 s.
  Neither difference closes the exact gate.
- **Resources:** 5.687863334 s total wall, 1.928103 s native wall,
  127,057,920 B peak and exactly 2,662 B state; no tuning, promotion, rotation,
  sweep, fresh-target, sibling, MPS or GPU work.
- **Decision:** refute fixed negative deepest/current-owner `-32` only. Owner
  localization is exact and should not be revisited. A later causal successor
  must condition the retained role on outcome/utility because conflicts can be
  productive; immediate ROI moves to Apple joint-score and O1C-0057.
- **Artifacts:**
  [`result`](O1C0056_CLAUSE_ROLE_CREDIT_SCREEN_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_061710_O1C-0056_clause-role-credit-screen-v1/RUN.md);
  authoritative JSON SHA-256
  `f2dda492e7c6af7d0cea12a9aeb33ae5da7b08d8e4e352c18b695f9683a48740`,
  manifest `ba7f92ebd96cc7879b2d3321be905ffb5b0ec52563fa0dcda08c821066f1dfac`,
  source freeze `9de519a973595b76f8a2ef512a5edc518499901a`.

## O1C-0057 — Multi-block parent-criticality rank transfer

- **Started:** 2026-07-19T06:27:56+02:00.
- **Recorded:** 2026-07-19T06:29:32+02:00.
- **Hypothesis:** the unchanged transferred O1C-0043 parent-criticality reader
  compounds rather than dilutes its complete-key signal when additional
  attacker-visible blocks from the same fresh key and nonce enter the stream.
- **Protocol:** one fresh uniform Full-256 target; eight contiguous public blocks;
  one shared panel of 4,096 decoys plus hidden truth; primary, key-rotated and
  clause-rotated scores at prefixes 1/2/4/8. Reader state, decoy calibration and
  all rank inputs freeze before one reveal; no refit, reweighting or sign choice.
- **Result:** `MULTIBLOCK_PARENT_CRITICALITY_COMPOUNDING_TRANSFER`. Primary truth
  ranks are `8/7/1/1` of 4,097. At prefix 8, key and clause rotations rank
  `3581/4037`; truth z is `+5.57888245`, and both the threshold and strict
  control-margin gates pass. Mean primary cross-block decoy correlation is
  `0.11818565`.
- **Boundary:** prefix-8 rank 1 is `12.000352` bits of discrimination inside the
  supplied panel. Candidate generation happened upstream. This is a transferred
  full-key scorer/orderer, not free key generation, `2^256` enumeration or exact
  recovery.
- **Resources:** 95.894570834 s elapsed, 193,544,192 B peak RSS, 32,776 candidate
  forward evaluations, 4,096 native probe branches, one fresh target/entropy/
  reveal; zero solver calls, sibling reads/writes, MPS or GPU work.
- **Decision:** support H-MULTIBLOCK-PARENT-CRITICALITY-067. Freeze the prefix-8
  scorer and integrate it into attacker-generated partial-assignment or bounded
  exact-search ordering. Do not treat a larger supplied decoy panel as the next
  scientific advance.
- **Artifacts:**
  [`result`](O1C0057_MULTIBLOCK_PARENT_CRITICALITY_RANK_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_062932_O1C-0057_multiblock-parent-criticality-rank-v1/RUN.md);
  authoritative JSON SHA-256
  `bae7899503ec0d349dd7da51ebaca3cef2982c4e53d1ca560adcffe7bff47971`,
  manifest `008b985868b18160711be70cc9fa2a7697d5888c5515702caef72228ea2a742e`,
  source freeze `ba44cbd064499b68e665aade71d15dca0c672b71`.

## O1C-0058 — Multi-block bit-vault gradient

- **Started:** 2026-07-19T07:06:54+02:00.
- **Recorded:** 2026-07-19T07:08:33+02:00; terminal serialization recovered at
  2026-07-19T07:39:33+02:00 without added science.
- **Protocol:** one fresh uniform Full-256 target and eight contiguous public
  blocks. The unchanged primary scorer selects one attended base from 4,096
  decoys; the same base plus all 256 one-bit neighbors is scored per block in
  primary/key-rotated/clause-rotated arms. Signed finite differences stream into
  three 256-cell `float64` vaults; all prefix-1/2/4/8 outputs and 13 public
  candidate checks freeze before one reveal.
- **Result:** `MULTIBLOCK_BIT_VAULT_NO_DIRECTIONAL_TRANSFER`. The attended base
  and primary prefix-8 candidate both have `127/256` correct bits: improvement
  `0`, longest correct confidence prefix `0`. Prefix-8 controls have `127` and
  `128` correct bits. Every candidate matches `0/8` public blocks; all exact and
  partial gates fail.
- **Resources:** 99.07695375000185 s elapsed, 211,124,224 B peak, 34,824
  candidate forwards, 112 direct ChaCha block evaluations, 2,048 B primary and
  6,144 B all-arm live state. Original parent/child CPU seconds are unavailable
  and remain `null`.
- **Decision:** close attended-best-decoy plus positive one-bit delta vault.
  Preserve O1C-0057 as a complete-key scorer; move directly to O1C-0059 exact
  partial-assignment joint scoring. Test APPLE8 as the matched augmentation at
  identical potential/threshold/budget by making the logically redundant public
  P20 units plus `P_b = P_0 + (Z_b - Z_0)` key-lane consequences explicit.
  APPLE8 adds no information or solutions; it must improve propagation/pruning.
  Crowd/elite consensus was not part of O1C-0058; a separate cheap scratch was
  control-negative only.
- **Recovery:** terminal JSON serialization failed on a NumPy `int64` only.
  Recovery source `d9d1a851f873ecd0afc33236adac52b8866ccb1f` validated the
  already-frozen science from source `09cc48b9d61b4cccbeaa7cf038404ac4f2a3b15a`
  with zero added entropy, reveal or scoring.
- **Artifacts:**
  [`result`](O1C0058_MULTIBLOCK_BIT_VAULT_GRADIENT_RESULT_20260719.md) and
  [`capsule`](../runs/20260719_070833_O1C-0058_multiblock-bit-vault-gradient-v1/RUN.md);
  authoritative JSON SHA-256
  `1ff36f9479b397f50c9421a7c0ba406df308ab8c9989d2e039e0874a1acbcb64`,
  manifest `9367abdae4b8514eec3c9518c8cfc54f9b8a34ce45ec4ebc5c009280507b3b06`.

## O1C-0059 / O1C-0060 — Joint-sieve commissioning failures

- **Recorded:** 2026-07-19T08:36:17+02:00 and
  2026-07-19T09:03:30+02:00.
- **Result:** both attempts are operational failures and carry no science claim.
  O1C-0059 preserved a native result but failed its post-native resource-ledger
  validation after truth access; O1C-0060 then failed the repaired incremental
  conflict ledger before any truth read. Each consumed exactly one native call
  and neither was retried.
- **Decision:** keep the artifacts as immutable commissioning breadcrumbs only.
  O1C-0061 is the first validated joint-sieve science result.
- **Artifacts:**
  [`O1C-0059`](O1C0059_MULTIBLOCK_JOINT_SCORE_SIEVE_RESULT_20260719.json) and
  [`O1C-0060`](O1C0060_MULTIBLOCK_JOINT_SCORE_SIEVE_CONFLICT_LEDGER_RESULT_20260719.json).

## O1C-0061 / APPLE-VIEW-0008 — Exact Full-256 joint pruning

- **Recorded:** 2026-07-19T09:19:54+02:00 and
  2026-07-19T09:55:09+02:00.
- **Baseline:** O1C-0061 validates the exact eight-block shared-key joint bound.
  It drops the admissible bound materially before any complete model, but emits
  zero safe trail cuts at requested 512/billed 513 conflicts and returns no key.
- **Matched result:** APPLE-VIEW-0008 adds only logically redundant public P20
  and exact cross-block key-lane consequences at the same target, potential,
  threshold and work. Minimum upper bound falls
  `24.7944466611→13.1979307788`, below threshold `14.6061787979`; safe trail
  cuts rise `0→6`, decisions fall `9166→4471`, and propagations fall
  `1227877→1178185`.
- **Classification:**
  `APPLE_VIEW_0008_STRICT_INCREMENTAL_EFFECT_NO_RECOVERY`. This is certified
  Full-256 search-branch removal, not key recovery; no complete key was returned
  and the Apple arm did not read truth.
- **Artifacts:**
  [`baseline`](O1C0061_MULTIBLOCK_JOINT_SCORE_SIEVE_SOFT_STOP_RESULT_20260719.json)
  and [`matched result`](apple_view_8/apple_view_8_matched_result.json).

## O1C-0062 / O1C-0063 / O1C-0064 — Exact 4K scaling boundary

- **Recorded:** 2026-07-19T10:25:19+02:00 through
  2026-07-19T11:45:27+02:00.
- **Result:** no member of this chain produced a science result and none was
  retried. O1C-0062 exposed a callback/teardown defect. O1C-0063 repaired the
  lifecycle and stayed in the real path for `17.763142674 s`, but its old
  wrapper lost the terminating cause. O1C-0064 preserves that cause exactly:
  `watchdog_memory` after `29.804627625 s`, with `1,040,285,696 B` observed at
  the guarded `1,040,187,392 B` threshold.
- **Boundary:** one native call per attempt; O1C-0064 returns no native result or
  key and reads no truth. Pure resource enlargement is now closed as the next
  move.
- **Decision:** reduce or delay the measured memory growth using the distinct
  APPLE-VIEW-0009 grouped bound before paying for another promotion.
- **Artifacts:**
  [`O1C-0062`](O1C0062_APPLE8_CROSSBLOCK_SIEVE_4K_RESULT_20260719.json),
  [`O1C-0063 diagnosis`](O1C0063_RESOURCE_WATCHDOG_DIAGNOSIS_20260719.md), and
  [`O1C-0064`](O1C0064_APPLE8_CROSSBLOCK_SIEVE_4K_RESOURCE_FIX_RESULT_20260719.json).

## APPLE-VIEW-0009 — Exact score-aware width-6 grouping

- **Recorded:** 2026-07-19T11:23:00+02:00.
- **Result:** `PUBLIC_EXACT_GROUPED_BOUND_STRICTLY_DOMINATES_PAIR_RELAXATION_NO_SEARCH_CLAIM`.
  The deterministic width-6 partition lowers the safe public root upper bound
  `269.7472723039718→262.68644197084643`, while groups fall `3805→2885`, rows
  `265256→176912`, and estimated indexed state
  `2510008→1710776 B`.
- **Validation:** exhaustive synthetic partial/completion safety, 10,000
  deterministic exact outward-sum checks and all focused tests pass. The build
  uses zero solver, truth or fresh-target calls.
- **Boundary:** this is a positive exact bound mechanism, not yet measured
  pruning or recovery.
- **Decision:** compile frozen grouping hash
  `3da85bae132d829252a68f0e3fd99220ea7d1ef365042806af810ff02f75f636`
  into the native Full-256 sieve and test it once against the O1C-0064 boundary.
- **Artifact:** authoritative
  [`result`](APPLE_VIEW_0009_EXACT_GROUPED_BOUND_RESULT_20260719.json).

## O1C-0065 — Matched exact width-6 native efficacy

- **Started:** 2026-07-19T12:36:01+02:00.
- **Recorded:** 2026-07-19T12:36:04+02:00.
- **Source commit:** `8f231003161c17608c3daba63da2a6ccf4d567da`.
- **Protocol:** one frozen native call on the exact APPLE-VIEW-0008 Full-256
  target with unchanged CNF, potential, threshold, seed and requested
  512/billed 513 conflicts. The sole science change is grouping hash
  `3da85bae132d829252a68f0e3fd99220ea7d1ef365042806af810ff02f75f636`.
- **Result:** `O1C65_GROUPED_WIDTH6_EFFICACY_RETAINED`. Root UB improves
  `292.30611344510277→262.68644197084643`, minimum observed UB improves
  `13.197930778790159→12.934208247009447`, derived cache shrinks
  `60,456→23,080 B`, and bounded persistent logical state shrinks
  `99,227→61,851 B`. Emitted cuts remain `6→6`; decisions remain
  `4,471→4,471`; propagations remain `1,178,185→1,178,185`. Status is
  `UNKNOWN`; no key is returned and truth is not read.
- **Resources:** `3.327685084 s` elapsed, `1.985387 s` child CPU,
  `0.346329 s` native wall, `386,547,712 B` native peak RSS, one native call,
  zero fresh targets/reveals/refits/MPS/GPU. Time and RSS are contextual.
- **Decision:** standalone width-6 tightening is terminal at matched 512 work.
  Do not retry it or promote it directly to the known 4K memory wall. The next
  distinct mechanism is a fixed bounded episode stream that persists only
  canonical threshold-certified emitted clauses for the identically bound
  `CNF ∧ score_potential >= threshold` problem and destroys solver memory after
  every episode.
- **Artifact:** authoritative
  [`result`](O1C0065_APPLE8_WIDTH6_GROUPED_SIEVE_RESULT_20260719.json), SHA-256
  `04c2e0d32fff6e7a8f685880049579c90c4a399b14518ee3e650b15d01834bfb`;
  ignored sealed capsule
  `runs/20260719_123602_O1C-0065_apple8-width6-grouped-sieve-v1`, manifest
  `0450c64d60ed84f10e76248367318e363131194cebe93d079bef4b8679e407f4`.

## O1C-0066 — APPLE8 episodic score-threshold no-good vault

- **Supersession:** this completed attempt consumes the earlier O1C-0064,
  APPLE-VIEW-0009 and O1C-0065 forward decisions to build/run the episodic vault;
  their timestamped text remains immutable and is no longer the current action.
- **Started:** 2026-07-19T13:58:54+02:00.
- **Recorded:** 2026-07-19T13:59:02+02:00.
- **Source commit:** `881c461c79dc1fd9aa51aed89d3f2a8b298c2284`.
- **Protocol:** a fixed bounded stream of fresh native APPLE8 subprocesses on
  the unchanged Full-256 target, CNF, potential, width-6 grouping, threshold,
  seed and requested 512 conflicts per episode. Only canonical fully emitted
  clauses valid for `CNF ∧ score_potential >= threshold` persist; ordinary
  solver learning, assignments, trail and group cache do not. A written intent
  consumes its ordinal and no ordinal is retriable.
- **Positive bounded efficacy:** episode 0 completes and grows the vault
  `0→6` clauses, `17,804` literals and `71,431 B`. Episode 1 completes and grows
  it `6→12` clauses with `+6` novel clauses, `+17,257` novel literals and one
  duplicate, ending at `140,483 B`. At the same requested 512 conflicts, the
  carried vault changes decisions `4,471→4,666`, propagations
  `1,178,185→1,230,568`, and minimum UB
  `12.934208247009447→7.973483108047071`; peak RSS changes only
  `388,907,008→389,234,688 B`.
- **Terminal:** episode 2 consumes its intent/call and stops in
  `adapter_validation` on `joint-score-sieve-v5 soft conflict ledger differs`.
  Classification is `EPISODIC_VAULT_OPERATIONAL_TERMINAL`. This is an adapter
  contract stop after two positive bounded episodes, not a scientific negative,
  recovery or authorization to retry/replay. Truth key bytes remain unread and
  no key is returned. Native conflict identities are constructed exactly, so
  the generic v8/v5 failure can only mean episode-2 `solve_conflicts >= 514` and
  overshoot `>= 2`, beyond the arbitrary frozen `+1`/513 cap. The exact value is
  lost because the adapter failure path retained null stdout.
- **Resources:** three native call intents/calls, two completed episodes,
  requested `1,536` and billed `1,025` conflicts, `0.716103 s` native wall,
  `8.157195 s` elapsed and maximum episode peak RSS `389,234,688 B`; zero fresh
  targets, entropy/reveal calls, refits, sibling writes, MPS or GPU work.
- **Decision:** preserve the final 12-clause vault. Target-free fixtures must
  preserve raw native stdout and replace the unsupported `+1`/513 cap with an
  honest actual-observed soft-limit ledger plus hard process/time/RSS caps while retaining exact algebraic
  ledger consistency. Freeze those adapter gates before a distinct non-replay
  O1C-0067 continues; no consumed O1C-0066 ordinal is run again.
- **Artifacts:** authoritative
  [`result`](O1C0066_APPLE8_EPISODIC_VAULT_RESULT_20260719.json), SHA-256
  `b8b61d0f2feaa9c544c1fef30cba4c7cead90c390a577a444405d45ad85000e3`;
  sealed capsule
  [`runs/20260719_135856_O1C-0066_apple8-episodic-vault-v1`](../runs/20260719_135856_O1C-0066_apple8-episodic-vault-v1/RUN.md), manifest
  `b0022997a1c316e71131268b3e3e5524aee4de8167013463f845646c8982d562`.

## O1C-0067 — APPLE8 sealed-vault continuation

- **Supersession:** this completed attempt consumes O1C-0066's forward decision
  after the target-free adapter-v9 gates passed. It is a distinct lineage call,
  not a replay of O1C-0066's consumed ordinal 2.
- **Started:** 2026-07-19T15:25:59+02:00.
- **Recorded:** 2026-07-19T15:26:04+02:00.
- **Source commit:** `865634458ef3f5b01a5881208eb028404b96f135`.
- **Protocol:** exactly one fresh native subprocess from the sealed 12-clause
  vault, using local ordinal `0`, lineage ordinal `3`, the unchanged reader,
  seed and requested 512-conflict soft horizon. Actual solve conflicts are
  billed without a numeric overshoot ceiling; process/time/RSS limits remain
  hard.
- **Result:** `EPISODIC_VAULT_SATURATED_NO_GAIN`. The call observes and bills
  `514` conflicts (`+2`) and fully emits one `2,951`-literal clause, SHA-256
  `b5da89ef9791d65487e214da71e4f36b0600ceea033cc1917c4ba9f392f89c84`.
  It is an input duplicate matching vault index `7` (zero-based; the eighth
  stored clause). Novel
  clauses/literals are `0/0`; input and output remain `12` clauses, `35,061`
  literals and `140,483 B`.
- **Search and resources:** decisions `4,517` and propagations `1,192,529` are
  `-149/-38,039` versus O1C-0066's last completed episode. Minimum UB is
  `9.111031965569408`, `+1.1375488575223374` versus the parent. Runner elapsed
  time is `4.553662 s`; native wall/CPU are `0.333463/0.921060 s`, and native
  peak RSS is `392,609,792 B`. One native call; zero key/truth/reveal/fresh
  target/entropy/refit/MPS/GPU work.
- **Decision:** the exact reader/seed/horizon is at a clause-generation fixed
  point. The retained vault still lowers matched search work, but this call adds
  no novelty, bound frontier or recovery. Do not replay it or blind-scale the
  same horizon. Test a complementary phase reader (`forcephase=true`,
  `phase=false`) or another explicitly precommitted reader operator next.
- **Artifacts:** authoritative
  [`result`](O1C0067_APPLE8_EPISODIC_VAULT_CONTINUATION_RESULT_20260719.json),
  SHA-256
  `c01ffe69198e997c6d3798e0b9f3190065bd7b58ec3ab1ba67a66a7ccd799f1f`;
  concise [`interpretation`](O1C0067_APPLE8_EPISODIC_VAULT_CONTINUATION_INTERPRETATION_20260719.md);
  sealed
  [`capsule`](../runs/20260719_152601_O1C-0067_apple8-vault-continuation-v1/RUN.md),
  manifest SHA-256
  `2562db062186fb5168e66c69943af83ba19a151bdc17489111a15dbb114f9341`.

## O1C-0068 — APPLE8 complementary phase reader

- **Supersession:** this completed attempt consumes O1C-0067's forward decision
  after the target-free complementary-reader gates passed. It is a distinct
  lineage call, not a replay of lineage ordinal `3`.
- **Started:** 2026-07-19T16:18:37+02:00.
- **Recorded:** 2026-07-19T16:18:58+02:00.
- **Source commit:** `8446414d73e871de829c182ca4cd5b500e4d9d14`.
- **Protocol:** exactly one fresh native subprocess from the sealed 12-clause
  vault, using local ordinal `0`, lineage ordinal `4`, forced initial phase `0`
  (`forcephase=true`, `phase=false`), seed `0` and requested 512-conflict soft
  horizon. Target, Full-256 CNF, potential, width-6 grouping, threshold and
  accounting are otherwise unchanged. Actual solve conflicts are billed without
  a numeric overshoot ceiling; process/time/RSS limits remain hard.
- **Result:** `EPISODIC_VAULT_COMPLEMENTARY_PHASE_GAIN`. Requested, actual and
  billed conflicts are exactly `512/512/512`, with zero overshoot. The call fully
  emits `195` clauses / `579,526` literals: `190` clauses / `564,667` literals
  are novel, `5` clauses are duplicates and `0` clauses remain pending. The
  vault grows `12→202` clauses, `35,061→599,728` literals and
  `140,483→2,399,911 B`; its final SHA-256 is
  `cd523334672dd75c068c2dd32fe218fb7ae55644c0d56e6347271bba3a9c1858`.
- **Search and resources:** decisions are `1,330`, propagations `31,944,523`,
  minimum UB `12.8607806294803` and root UB `262.68644197084643`. Runner elapsed
  time is `21.9159 s`; native wall/CPU are `5.331635/5.925889 s`, and native
  peak RSS is `397,099,008 B`. Native status is `UNKNOWN`; one native call; no
  model or key, no truth read, and zero reveal/entropy/fresh-target/refit/MPS/GPU
  work.
- **Claim boundary:** the complementary reader unlocks a large distinct exact
  score-threshold exclusion population, which is a meaningful mechanism
  frontier. It is not key recovery, a SAT model, UNSAT, global threshold-region
  exhaustion or authorization to replay/sweep. The concise interpretation
  formally audits the frozen threshold and explains why O1C-0066 episode 1's
  minimum UB is a visited-partial-trail statistic, not a population score,
  global maximum or exhaustion certificate.
- **Decision:** preserve the sealed 202-clause vault. The precommitted successor
  was exactly one explicit O1C-0069 forced-phase-1 composition call from that
  vault at the same seed `0` and requested `512` conflicts, a distinct operator
  rather than replay or phase sweep. If the
  observed O1C-0068 195-clause/579,526-literal envelope repeats and every clause
  is novel, the vault would reach `397` clauses, `1,179,254` literals and
  `4,718,795 B`, below the frozen caps. This is a capacity-planning scenario,
  not a formal maximum for a 512-conflict call; the hard native capacity guard
  remains fail-closed. O1C-0069 later executes this sole decision and returns
  zero novelty with exact O1C-0067 phase-1 trace identity, closing passive
  composition and selecting a vault-conditioned active phase field next.
- **Artifacts:** authoritative
  [`result`](O1C0068_APPLE8_COMPLEMENTARY_PHASE_RESULT_20260719.json), SHA-256
  `d494887d2be96516211acf09ff8852a88a44576044723223b9057942fd7aea80`;
  concise
  [`interpretation`](O1C0068_APPLE8_COMPLEMENTARY_PHASE_INTERPRETATION_20260719.md);
  sealed
  [`capsule`](../runs/20260719_161838_O1C-0068_apple8-complementary-phase-v1/RUN.md),
  manifest SHA-256
  `dd0236774c1352238cce86458a8f01380aa32dc538dbe80a3c1744b0f126a745`.

## O1C-0069 — APPLE8 alternating-reader composition

- **Supersession:** this completed attempt consumes the sole O1C-0068 forward
  decision after all target-free reader, identity and capacity gates passed. It
  is a distinct lineage call, not a replay of lineage ordinal `4`.
- **Started:** 2026-07-19T17:08:24+02:00.
- **Recorded:** 2026-07-19T17:08:40+02:00.
- **Source commit:** `d6dfc06f3e7d6dfcc29d696829927b132bad23aa`.
- **Protocol:** exactly one fresh native subprocess imports the sealed
  202-clause O1C-0068 vault, uses local ordinal `0`, lineage ordinal `5`,
  explicit forced phase `1`, seed `0` and requested 512-conflict soft horizon.
  Target, Full-256 CNF, potential, width-6 grouping, threshold and actual-work
  accounting remain unchanged. No retry is authorized.
- **Result:** `EPISODIC_VAULT_ALTERNATING_READER_NO_GAIN`. Requested, actual
  and billed conflicts are `512/514/514`. The call fully emits one
  `2,951`-literal clause, SHA-256
  `b5da89ef9791d65487e214da71e4f36b0600ceea033cc1917c4ba9f392f89c84`;
  it is the input duplicate at zero-based vault index `7` (eighth clause), so
  novel clauses/literals are `0/0`. Input and
  output are byte-identical at `202` clauses / `599,728` literals /
  `2,399,911 B`, SHA-256
  `cd523334672dd75c068c2dd32fe218fb7ae55644c0d56e6347271bba3a9c1858`.
- **Exact fixed point:** conflicts, decisions (`4,517`), propagations
  (`1,192,529`), minimum/root upper bounds
  (`9.111031965569408/262.68644197084643`), emitted clause, terminal assignment
  hash and native trace SHA-256
  `676386a030ce3dcfea0fccdaea60d482a2da8de4992102669585fff3fb896a91`
  all exactly equal O1C-0067's phase-1 trajectory. The additional 190 phase-0
  clauses do not perturb this bounded passive-reader path.
- **Resources:** runner elapsed `16.869109082996147 s`; native wall/CPU
  `0.367456/1.080018 s`; native peak RSS `398,032,896 B`; runner peak RSS
  `323,895,296 B`; one native call and zero key/truth/reveal/fresh-target/
  entropy/refit/MPS/GPU work. Known completed lineage billing is `2,565`; exact
  total remains unavailable because O1C-0066 ordinal 2 is unbilled.
- **Decision:** refute only one-step passive alternating-reader composition at
  this exact reader/seed/horizon. Do not replay ordinal `5`, run a second
  alternation, sweep phase/horizon or scale RAM. Derive a target-free bounded
  vault-conditioned phase field and test whether stored evidence can actively
  steer decisions before authorizing any O1C-0070 Full-256 call.
- **Artifacts:** authoritative
  [`result`](O1C0069_APPLE8_ALTERNATING_READER_RESULT_20260719.json), SHA-256
  `43512370d7243d57bb3ffaed445ee9196315e350d3ee1169ee0c0d8ad94ba89b`;
  concise
  [`interpretation`](O1C0069_APPLE8_ALTERNATING_READER_INTERPRETATION_20260719.md);
  sealed
  [`capsule`](../runs/20260719_170824_O1C-0069_apple8-alternating-reader-v1/RUN.md),
  manifest SHA-256
  `2a78e568f0be7eafad4d117cd84aeadd0d495d19296d8ba85676496219377cb8`.

## O1C-0070 — APPLE8 vault-conditioned phase reader

- **Supersession:** this completed attempt consumes O1C-0069's sole forward
  decision after the target-free field, native, adapter, public consequence,
  source and capacity gates passed. It is a distinct lineage call, not a replay
  of ordinal `5`.
- **Started:** 2026-07-19T18:10:48+02:00.
- **Recorded:** 2026-07-19T18:11:03+02:00.
- **Source commit:** `c5ad5c40f0ac84f65d281cf2366d2ca6b6c49a52`.
- **Protocol:** exactly one fresh native subprocess imports the sealed 202-clause
  vault, uses local ordinal `0`, lineage ordinal `6`, seed `0` and the requested
  512-conflict soft horizon. The exact O1C-0068 190-clause suffix supplies a
  `139` positive / `116` negative / one fallback phase field; native applies
  `255` per-variable phase calls. Target, CNF, potential, grouping, threshold
  and actual-work billing are unchanged. The reader changes polarity only, not
  variable order or confidence magnitude. No retry is authorized.
- **Result:** `EPISODIC_VAULT_ACTIVE_PHASE_READER_NO_GAIN`. Requested, actual
  and billed conflicts are `512/514/514`. The call emits `0` eligible clauses:
  `0` novel, `0` duplicate and `0` pending. No model or key is returned. Input
  and output remain byte-identical at `202` clauses / `599,728` literals /
  `2,399,911 B`, SHA-256
  `cd523334672dd75c068c2dd32fe218fb7ae55644c0d56e6347271bba3a9c1858`.
- **Active-not-gainful comparison:** versus O1C-0069, decisions fall
  `4,517→2,297`, propagations `1,192,529→1,169,826`, and minimum UB rises
  `9.111031965569408→18.846601115977638`; root UB remains
  `262.68644197084643`. Native trace changes from `676386a030ce3dcf…` to
  `5c5fb773ac889d46bc26c2742dccfe4ca6559f7dd5f02d5dd0f83b1760aa712f`.
  This proves active steering into a higher-minimum-UB visited population, but
  the precommitted key-or-novel-clause gate fails exactly.
- **Threshold clarification:** `tau=14.606178797892962` and minimum UB use the
  same compiled metric/direction but different populations/statistics. The
  `7.973483108047071` comparison belongs to O1C-0066 episode 1, not O1C-0068;
  strict `U(a)<tau` is only a safe local prune for the visited trail `a`.
- **Resources and lineage:** runner elapsed `16.31510445800086 s`; native wall/
  CPU `0.316808/1.023602 s`; native peak RSS `406,568,960 B`; runner peak RSS
  `326,664,192 B`. Only ordinal `6` is consumed. Known completed lineage billing
  becomes `3,079`; the full actual total remains `null` because failed ordinal
  `2` is unbilled. One native call and zero key/truth/reveal/fresh-target/
  entropy/refit/MPS/GPU work.
- **Decision:** refute `H-VAULT-CONDITIONED-PHASE-074` specifically for
  phase-only gain while retaining the active-not-inert trace. Do not replay
  ordinal `6`, issue a second phase call, sweep phase/horizon or raise RAM.
  Separately precommit a confidence-ranked `cb_decide`/variable-order operator
  with a new target-free specification and attempt identity.
- **Artifacts:** authoritative
  [`result`](O1C0070_APPLE8_VAULT_PHASE_READER_RESULT_20260719.json), SHA-256
  `778d2b91935ff2ae663ea706e5b7b66c8cfed2f02007ba8359e8c1cb7ff45cd7`;
  concise
  [`interpretation`](O1C0070_APPLE8_VAULT_PHASE_READER_INTERPRETATION_20260719.md);
  sealed
  [`capsule`](../runs/20260719_181048_O1C-0070_apple8-vault-phase-reader-v1/RUN.md),
  manifest SHA-256
  `ca5e0dfc724dc541b5311e2fc1453fc017f4ccd562d510aad341a53188d194c2`.

## O1C-0071 — APPLE8 vault-ranked decision

- **Supersession:** this completed attempt consumes O1C-0070's sole forward
  decision after the target-free rank, callback, public consequence, source and
  capacity gates passed. It is a distinct lineage call, not a replay of ordinal
  `6` or another phase call.
- **Started:** 2026-07-19T19:27:38+02:00.
- **Recorded:** 2026-07-19T19:28:15+02:00.
- **Source commit:** `66400bc6cc76653fb0a4b2c5bd64af498f4a49d3`.
- **Protocol:** exactly one fresh native subprocess imports the sealed 202-clause
  vault, uses local ordinal `0`, lineage ordinal `7`, seed `0` and requested
  512-conflict soft horizon. The reader orders the 255 nonzero-delta key
  variables by descending absolute vault vote, descending singleton grouped-gap
  and ascending variable, with frozen vote sign. Variable `241` is omitted.
  Native uses `cb_decide`; phase calls and rank sweeps are both zero. No retry is
  authorized.
- **Result:** `EPISODIC_VAULT_ACTIVE_RANKED_DECISION_NO_GAIN`. Requested and
  observed/billed conflicts are `512/513`; native status is `0`. The call emits
  `0` eligible/novel/duplicate clauses and returns no model or key. Input/output
  remain byte-identical at `202` clauses / `599,728` literals / `2,399,911 B`,
  SHA-256
  `cd523334672dd75c068c2dd32fe218fb7ae55644c0d56e6347271bba3a9c1858`.
- **Active callback:** `763` `cb_decide` calls comprise `499` nonzero and `264`
  zero/delegate returns, `255` unique variables and `244` redecisions. First
  fallback is call `256`. Versus O1C-0070, decisions fall `2,297→763`
  (`-1,534`, `-66.78%`), propagations rise
  `1,169,826→91,260,183` (`+90,090,357`, `78.01x`), and minimum UB rises
  `18.846601115977638→19.297551436176224` (`+0.45095`). Root UB remains
  `262.68644197084643`.
- **Tail-cascade diagnosis:** ranks `1..248` form a callback-visible stable
  prefix and are never returned twice.
  Ranks `249..255` incur `1/3/7/15/31/62/125` extra returns, summing to the
  exact `244` redecisions. Static same-sign reassertion after backtrack builds a
  truncated binary counter and a propagation furnace instead of opening a new
  causal direction. Native wall rises `0.316808→14.818087 s` (`46.77x`) versus
  O1C-0070; lower decisions are not gain.
- **Threshold clarification:** `tau=14.606178797892962` and minimum UB use the
  same compiled metric/direction but different populations/statistics. The
  `7.973483108047071` comparison belongs to O1C-0066 episode 1, not O1C-0068;
  strict `U(a)<tau` is only a safe local prune for the visited trail `a`.
- **Resources and lineage:** runner elapsed `36.94019316699996 s`; native wall/
  CPU `14.818087/15.388436 s`; native peak RSS `405,553,152 B`; runner peak RSS
  `283,738,112 B`. Only ordinal `7` is consumed. Known completed lineage billing
  becomes `3,592`; the full actual total remains `null` because failed ordinal
  `2` is unbilled. One native call and zero key/truth/reveal/fresh-target/
  entropy/refit/MPS/GPU work.
- **Decision:** refute `H-CONFIDENCE-RANKED-DECIDE-075` for static same-sign
  reassertion while retaining the strong-order-control evidence. Do not rerun
  O1C-0071, replay ordinal `7`, sweep rank/phase/horizon or raise RAM. Next
  precommit a backtrack-release/one-shot causal reader that injects every ranked
  bit at most once and permanently delegates it after backtrack.
- **Artifacts:** authoritative
  [`result`](O1C0071_APPLE8_VAULT_RANKED_DECISION_RESULT_20260719.json), SHA-256
  `84ffbe35ae83266dd4993ad70b6dc988f4a13a8595861c23f36f0d610334cb41`;
  concise
  [`interpretation`](O1C0071_APPLE8_VAULT_RANKED_DECISION_INTERPRETATION_20260719.md);
  machine-readable
  [`tail analysis`](O1C0071_RANKED_DECISION_TAIL_CASCADE_ANALYSIS_20260719.json),
  SHA-256
  `8172db9a9d8265f61a1b1191682db06f879939d99271b0f5ba96108f7ccb8259`;
  sealed
  [`capsule`](../runs/20260719_192742_O1C-0071_apple8-vault-ranked-decision-v1/RUN.md),
  artifact-manifest SHA-256
  `c7bbbd9d7ad0d37b80b956a3ad8141254a460ddf763ae84109a067e0343294d9`.

## O1C-0072 — APPLE8 vault backtrack release

- **Supersession:** this completed attempt consumes O1C-0071's sole authorized
  successor after the monotone-cursor, consume-once, release, target-free
  sequence, source and capacity gates passed. It is a distinct mechanism and
  lineage call, not an O1C-0071 retry or ordinal-7 replay.
- **Started:** 2026-07-19T20:44:18+02:00.
- **Recorded:** 2026-07-19T20:44:41+02:00.
- **Source commit:** `bf1ffaad30ac276c2fcc3b332207c5933bf96443`.
- **Protocol:** exactly one fresh native subprocess imports the unchanged sealed
  202-clause vault and immutable 255-variable signed rank, uses local ordinal
  `0`, lineage ordinal `8`, seed `0` and requested 512-conflict soft horizon.
  The cursor consumes every rank row permanently before acting, returns each
  ranked literal at most once, consumes rows already assigned before their
  opportunity, never rewinds after backtrack and delegates with zero after rank
  exhaustion. Phase calls, rank sweeps and retries are zero.
- **Result:**
  `EPISODIC_VAULT_BACKTRACK_RELEASE_MECHANISM_WORK_GAIN_NO_RECOVERY`.
  Requested, observed and billed conflicts are `512/512/512`; native status is
  `0`. The call emits `0` eligible/novel/duplicate clauses and returns no model
  or key. Input/output remain byte-identical at `202` clauses / `599,728`
  literals / `2,399,911 B`, SHA-256
  `cd523334672dd75c068c2dd32fe218fb7ae55644c0d56e6347271bba3a9c1858`.
- **Validated release mechanism:** `1,155` `cb_decide` calls comprise `255`
  nonzero once-returns followed by `900` zero/delegate returns; first fallback is
  call `256`. All `255` guided literals are later observed released, every rank
  row is consumed, and redecisions/phase calls are exactly `0`. The bounded live
  guidance state is `2,140 B`.
- **Matched-work gain:** versus O1C-0071, propagations fall
  `91,260,183→5,763,035` (`-85,497,148`), an exact
  `15.835437924635196x` ratio or `93.685049919%` reduction. Decisions rise
  `763→1,155` (`+392`), and minimum UB rises
  `19.297551436176224→19.57599384995442` (`+0.278442413778194`); root UB
  remains `262.68644197084643`. The predeclared secondary mechanism/work gate
  passes because repeated-ranked-bit telemetry is zero and propagation work is
  below half the parent. This validates furnace removal, not key recovery,
  entropy reduction or threshold-region exhaustion.
- **Threshold boundary retained:** `tau=14.606178797892962` and minimum UB use
  the same compiled score metric and retained direction but different
  populations/statistics. O1C-0066 episode 1's `7.973483108047071` is not an
  O1C-0068 or O1C-0072 result. For a visited trail `a`, strict
  `U(a)<tau` safely excludes only its completions from the retained
  `S(k)>=tau` region; root UB remains above threshold, so no global prune or
  UNSAT follows.
- **Resources and lineage:** end-to-end elapsed `23.25862954198965 s`; native
  wall/CPU `1.193428/1.858495 s`; native peak RSS `395,214,848 B`; runner peak
  RSS `286,539,776 B`. Only ordinal `8` is consumed. Known completed lineage
  billing becomes `4,104`; the full actual total remains `null` because failed
  ordinal `2` is unbilled. One native call and zero key/truth/reveal/
  fresh-target/entropy/refit/MPS/GPU work.
- **Decision:** support `H-BACKTRACK-RELEASE-076` at its mechanism/work level.
  Preserve the one-shot release primitive, but do not relabel it as recovery or
  entropy. Do not rerun O1C-0072, replay ordinal `8`, or sweep rank/phase/
  horizon/RAM. Next derive the highest-ROI genuinely new O1C-0073 evidence or
  causal operator from this breadcrumb before freezing another call.
- **Artifacts:** authoritative
  [`result`](O1C0072_APPLE8_VAULT_BACKTRACK_RELEASE_RESULT_20260719.json),
  SHA-256
  `e441a32de808ee33e2245ea69af4e6ad6f246311e5a410b0cbab4a63dbd165d8`;
  sealed
  [`capsule`](../runs/20260719_204421_O1C-0072_apple8-vault-backtrack-release-v1/RUN.md),
  artifact-manifest SHA-256
  `83bbc2438fc33e3a61fdf5b23b589574c6a12cfaefd9fc2f0e7c4c4e84b521f8`.

## O1C-0073 — APPLE8 vault release contrast

- **Supersession:** this completed attempt consumes O1C-0072's sole forward
  decision after the original-first, release-gated hard-opposite reader, bounded
  queue/state, target-free consequence, source and capacity gates passed. It is
  a distinct mechanism and lineage call, not an O1C-0072 retry or ordinal-8
  replay.
- **Started:** 2026-07-19T21:56:14+02:00.
- **Recorded:** 2026-07-19T21:56:54+02:00.
- **Source commit:** `a1a447f47b4e7bec833f1148330573fefa8e3119`.
- **Protocol:** exactly one fresh native subprocess imports the unchanged sealed
  202-clause vault and immutable 255-variable signed rank, uses local ordinal
  `0`, lineage ordinal `9`, seed `0` and requested 512-conflict soft horizon.
  Native first preserves O1C-0072's monotone consume-once original reader. A
  genuine original-literal release enqueues that rank, and only after original
  rank exhaustion can the earliest released, currently unassigned hard opposite
  be returned once. Assigned contrasts are deferred and retained. Phase calls,
  retries, replays and sweeps are zero.
- **Result:** `EPISODIC_VAULT_CAPACITY_TERMINAL`. Native status is `0`; requested,
  actual and billed conflicts are `512/179/179`, leaving `333` requested
  conflicts unused. The process fully emits `313` eligible exact threshold
  no-goods / `803,144` literals: `311` independently certified novel clauses /
  `798,046` novel literals and two exact duplicates. It returns no model or key
  and does not prove threshold-region exhaustion. The fail-closed published
  output vault therefore remains the byte-identical input at `202` clauses /
  `599,728` literals / `2,399,911 B`, SHA-256
  `cd523334672dd75c068c2dd32fe218fb7ae55644c0d56e6347271bba3a9c1858`.
- **Capacity terminal:** retaining all 311 novel clauses would produce exactly
  `202+311=513` clauses, one above the clause cap `512`. Their combined
  `1,397,774` literals remain below the `1,600,000` literal cap and the computed
  `5,593,339 B` serialization remains below the `8,388,608 B` payload cap.
  Thus `capacity_clause_count`, and no other vault cap, terminates the episode;
  capacity is the blocker rather than absence of newly certified evidence.
- **Validated contrast mechanism:** all `255` originals are returned and later
  released/enqueued; all `255` hard opposites are returned and later released.
  The `6,250` callbacks comprise `510` nonzero and `5,740` zero/delegate
  returns, with `255` paired variables, `255` second decisions, zero same-sign
  redecisions, maximum/terminal queue `253/0`, and two unique deferred-assigned
  ranks. Guidance is bounded at `706 B` live and telemetry at `33,490 B`.
- **Search telemetry:** decisions are `6,250`, propagations `3,278,941`, minimum
  UB `13.16709627777236` and root UB `262.68644197084643`. Versus O1C-0072,
  decisions change by `+5,095`, propagations by `-2,484,094` and minimum UB by
  `-6.408897572182058`. These are diagnostic deltas, not a gain, recovery or
  entropy classification.
- **Formal threshold clarification:** `tau=14.606178797892962` and every
  reported UB use the same compiled score metric and retained direction
  `S(k)>=tau`; minimum UB is instead the minimum of an admissible upper-bound
  statistic over the visited partial trails. The value `7.973483108047071`
  belongs to O1C-0066 episode 1, not O1C-0068; O1C-0068's minimum UB is
  `12.8607806294803`. For any visited trail `a`, admissibility gives
  `S(k)<=U(a)` for every completion `k` of `a`, so strict `U(a)<tau` safely
  prunes exactly those descendants from the retained region. It does not prune
  other trails: root `U(root)=262.68644197084643>tau`, so neither a global prune,
  UNSAT nor threshold-region exhaustion follows.
- **Resources and lineage:** runner elapsed `40.378152000004775 s`; native wall/
  CPU `0.754070/1.479117 s`; native peak RSS `431,915,008 B`; runner peak RSS
  `352,075,776 B`; persistent artifacts `31,718,876 B`. Only ordinal `9` is
  consumed. Known completed lineage billing becomes `4,283`; the full actual
  total remains `null` because failed ordinal `2` is unbilled. One native call
  and zero key/truth/reveal/fresh-target/entropy/refit/MPS/GPU work.
- **Decision:** support `H-RELEASE-CONTRAST-077` at the exact-emission mechanism
  level, while retaining the formal capacity-terminal/no-recovery result. Do not
  retry O1C-0073, replay ordinal `9`, or sweep rank, phase or horizon. Preserve
  all 513 certified exact clauses in an external causal attic, derive a bounded
  target-free active subset with deliberate headroom, and freeze that new
  O1C-0074 mechanism before any further science call.
- **Artifacts:** authoritative
  [`result`](O1C0073_APPLE8_VAULT_RELEASE_CONTRAST_RESULT_20260719.json), SHA-256
  `43fb980b50fef20f9bc4bdcfd2ecd6e0f1f7df3bcee9297b0005bb55e4ea0cdc`;
  sealed
  [`capsule`](../runs/20260719_215617_O1C-0073_apple8-vault-release-contrast-v1/RUN.md),
  artifact-manifest SHA-256
  `ad2791ff4ae09e9426878be4ba2f3b55eb77c85f46308c7a506d0dc96111317d`;
  native-result SHA-256
  `bf5f0ce2f72b9d86b5bb6a7fa08e44f777a0980c0bbbd2e0ed9aaa1bca20410a`.

## O1C-0074 — APPLE8 causal-attic stream

- **Started:** 2026-07-19T23:18:23+02:00.
- **Recorded:** 2026-07-19T23:21:48+02:00.
- **Source/execution:** `a5f2ad130e2e13c39a5e888f927d86d5fdd68d78`.
- **Protocol:** retain the complete O1C-0073 corpus as immutable attic chunks and
  all duplicate witness occurrences as separate ledger events; keep the
  immutable 202-clause parent vault as the reader/rank source; project exactly
  256 target-free clauses into each fresh solver; run local ordinals `0..3` /
  lineage ordinals `10..13` for exactly 128 requested conflicts apiece; archive
  and reproject durably after every completed call. No K/rank/phase/horizon
  sweep, retry or replay is permitted.
- **Aggregate result:** `CAUSAL_ATTIC_STREAM_NOVEL_CLAUSE_GAIN`. All `4/4`
  calls complete with status `0`, exact aggregate `512/512` requested/billed
  conflicts and no operational failure. The complete attic grows
  `513→550` unique clauses, `1,397,774→1,488,224` literals and
  `515→558` occurrences; duplicate occurrences grow `2→8`. Exactly 37
  globally novel exact threshold-relative exclusions are retained. Live
  residency stays at 256 clauses and the final active state is
  `652,184` literals / `2,609,951 B`, SHA-256
  `78696f2b662beda4b371aa547350cc66b2105bc4dcaf0b982af2d1279e3012ed`.
- **Episode 0 / lineage 10:** `128/128`, 2,437 decisions, 2,956,417
  propagations, minimum/root UB
  `13.527469461337148/262.68644197084643`. Six safe threshold prunes emit six
  exact global duplicates at union indices `202..207`; unique clauses remain
  513 while occurrences grow `515→521` and duplicates `2→8`. Their recurrence
  promotes all six previously inactive clauses, changing active SHA
  `fb7528bf…→ccfad8b3…`.
- **Episode 1 / lineage 11:** `128/128`, 3,536 decisions, 2,954,223
  propagations, minimum/root UB
  `13.140486923093844/262.68644197084643`. All 37 safe-prune emissions are
  globally novel, becoming union indices `513..549`; attic occurrences and
  unique clauses both grow by 37. Reprojection changes active SHA
  `ccfad8b3…→78696f2b…`.
- **Episodes 2/3 / lineages 12/13:** each is exactly `128/128`, 2,288
  decisions, 2,890,144 propagations, minimum/root UB
  `14.67138759145431/262.68644197084643`, zero prunes and zero emissions.
  Active vault, reader evidence, sieve trace and vault telemetry are
  bit-identical. The static projection is therefore an exact fixed point at
  this reader/seed/horizon and must not be replayed.
- **Mechanistic result:** episode-0 recurrence changes bounded attention, and
  the changed live projection exposes 37 new exact clauses one episode later.
  The complete attic retains both repetition and novelty while the active state
  remains constant-size. Support `H-CAUSAL-ATTIC-078`; do not claim that the six
  promoted clauses are uniquely necessary under every possible policy.
- **Formal threshold clarification:** `tau=14.606178797892962` and UB use the
  same compiled score units and retained direction `S(x)>=tau`, but not the same
  population/statistic. For visited trail `a`, admissibility gives
  `S(x)<=U(a)` for every completion, hence strict `U(a)<tau` safely prunes only
  that trail's descendants. The historical `7.973483108047071` is O1C-0066
  episode 1, not O1C-0068; O1C-0068 is `12.8607806294803`. O1C-0074 episodes
  0/1 have below-threshold minima and `6/37` local prunes; episodes 2/3 have
  minimum `14.67138759145431>tau` and zero prunes. Root UB remains
  `262.68644197084643>tau`, so no global prune, UNSAT or exhaustion follows.
- **Resources and lineage:** elapsed `204.95784179099428 s`; runner peak RSS
  `504,233,984 B`; largest native episode peak `412,270,592 B`; persistent
  artifacts `30,567,197 B`. Ordinals `10..13` are consumed and known completed
  lineage billing becomes `4,795`; the full actual total remains `null` because
  failed ordinal `2` is unbilled. Zero key/truth/fresh-target/entropy/reveal/
  refit/MPS/GPU work.
- **Decision:** preserve the complete 550-clause/558-occurrence attic, separate
  rank source and final K256 projection. Do not replay O1C-0074 or sweep K,
  rank, phase, horizon, seed, threshold, RAM or caps. Before O1C-0075, perform
  zero-call analysis and freeze one nonrepeating bounded residency/attention
  rule; the exact rule remains pending that analysis.
- **Artifacts:** authoritative
  [`result`](O1C0074_APPLE8_CAUSAL_ATTIC_STREAM_RESULT_20260719.json), SHA-256
  `b6bc2895459e3256fa4c857b67bd786b36d80ab5018a9c73709a2096cd169127`;
  [`interpretation`](O1C0074_APPLE8_CAUSAL_ATTIC_STREAM_INTERPRETATION_20260719.md);
  sealed
  [`capsule`](../runs/20260719_231823_O1C-0074_apple8-causal-attic-stream-v1/RUN.md),
  artifact-manifest SHA-256
  `7a3f272268296005c5c6e532d377eb100244f38e941a102876abbfd732a8049b`.
  Capsule `result.json` is byte-identical to the published result and all
  `54/54` manifest entries validate. `publication_source.json` is only the
  pre-finalization source (`persistent_artifact_bytes=0` versus final
  `30,567,197`) and is not an authoritative result citation.

## O1C-0075 — APPLE8 causal-residency stream

- **Started:** 2026-07-20T00:27:24+02:00.
- **Recorded:** 2026-07-20T00:28:57+02:00.
- **Source/execution:** `1b30cc06b3ab28d94df773cc854a7814af9fb210`.
- **Protocol:** keep O1C-0074's 550-clause / 558-occurrence attic and immutable
  202-clause rank source; rotate two fresh target-free K256 pages at local
  ordinals `0..1` / lineage `14..15`, exactly 128 requested conflicts each;
  reject used page hashes, preserve every occurrence and stop after call two.
- **Result:** `CAUSAL_RESIDENCY_STREAM_NO_NOVEL_GAIN`. Both calls complete at
  exact `128/128` requested/billed work, aggregate `256/256`, with zero prunes,
  emitted occurrences, novel clauses or model. Input pages `82b1512a…` and
  `db3acd5e…` are byte-distinct, but both reproduce trace `f64441a2…`, 2,288
  decisions, 2,890,144 propagations, minimum/root UB
  `14.67138759145431/262.68644197084643` and O1C-0074 episodes 2/3 exactly.
- **Residency boundary:** inherited parent plus Page 1 and Page 2 cover all
  `545/545` undominated clauses and leave zero residency debt. A deterministic
  unused next page is produced at SHA `5b459ea4…`; the attic remains exactly
  550 clauses / 558 occurrences / eight duplicate occurrences. Paging succeeds
  operationally, while pure rotation is scientifically inert at this horizon.
- **Threshold boundary:** `tau=14.606178797892962` and UB share score units and
  retained direction but not statistic/population. Strict `U(a)<tau` safely
  prunes only descendants of visited trail `a`; both O1C-0075 minima exceed
  `tau`, so there are zero local prunes and no global-exhaustion implication.
  The historical `7.973483108047071` is O1C-0066 episode 1, not O1C-0068;
  O1C-0068 is `12.8607806294803` and remains untouched.
- **Resources:** elapsed `93.29592229200352 s`; runner peak RSS `482,541,568 B`;
  native peaks `411,435,008 B` / `408,993,792 B`; persistent artifacts
  `20,788,748 B`. Zero truth/reveal/fresh-target/refit/MPS/GPU/publication-
  recovery calls.
- **Decision:** do not replay lineages `14/15` or rotate another page. Preserve
  the exact coverage ledger. The next high-ROI mechanism is a target-free live
  reader for Page 3's unique nearest zero-true no-good: union index 526, clause
  SHA `c4a9c471…`, 2,409 false / 29 unassigned under the sealed public terminal
  assignment. Use one lineage-16/128-conflict falsify-then-release-contrast
  call. Preserve the ten exact pair resolvents as a later compiler breadcrumb;
  their direct terminal distance is much larger.
- **Artifacts:** authoritative
  [`result`](O1C0075_APPLE8_CAUSAL_RESIDENCY_STREAM_RESULT_20260720.json), SHA-256
  `1307be5e1c140f27ec76873a212785f7dae9b5dd986ca8f953e94809e31639c9`;
  [`interpretation`](O1C0075_APPLE8_CAUSAL_RESIDENCY_STREAM_INTERPRETATION_20260720.md);
  sealed
  [`capsule`](../runs/20260720_002724_O1C-0075_apple8-causal-residency-stream-v1/RUN.md),
  artifact-manifest SHA-256
  `3a421ee236af5afe46011314d74c25b726a2e7f35e9963ae8d4a862e070327f9`.
  Capsule `result.json` is byte-identical to the published result and all
  `41/41` manifest entries validate.

## O1C-0076 — APPLE8 live causal-frontier reader

- **Started:** 2026-07-20T01:36:32+02:00.
- **Recorded:** 2026-07-20T01:37:20+02:00.
- **Source/execution:** `f78424e92b1035a07a70350f0ad5666f2c9459e4`.
- **Protocol:** use fresh Page 3 `5b459ea4…`, the immutable 550-clause /
  558-occurrence attic and separate 202-clause rank source; bind union clause
  526's 29 public residuals; invoke the unchanged release-contrast parent first
  on every callback and replace only a parent zero with one falsifying residual,
  followed by its satisfying opposite only after genuine release. Consume local
  ordinal 0 / lineage 16 once at exactly 128 requested conflicts with no retry.
- **Result:** `CAUSAL_FRONTIER_NO_ACTIVATION_NO_GAIN`. The sole call requests
  and bills `128/128` conflicts, returns status `0`, makes 2,288 decisions and
  2,890,144 propagations, and records zero substitutions, trace change, safe
  prunes, emitted occurrences, globally novel clauses or model. Native trace
  remains `f64441a2…`; minimum/root UB is
  `14.67138759145431/262.68644197084643`.
- **Activation diagnosis:** the parent records 510 nonzero and 1,778 zero
  returns; its first zero is callback 256. At that callback all 29 residual rows
  are already assigned, so the frontier cursor consumes them all without a
  return: 18 are preassigned in the falsifying sign and 11 in the rescue sign.
  There are zero releases or contrasts. Only five residual variables occur in
  the parent's 255 ranked rows; propagation assigned the other 24 before first
  delegation. `prior_distance_reached=true`, but `unit_distance_reached=false`.
- **Threshold boundary:** `tau=14.606178797892962` and UB share score units and
  retained direction but not statistic/population. Minimum UB
  `14.67138759145431>tau` yields zero prunes. The historical
  `7.973483108047071` is O1C-0066 episode 1; O1C-0068 is
  `12.8607806294803` and remains untouched.
- **Resources:** runner elapsed `47.79094816700672 s`, runner peak RSS
  `408,141,824 B`; native wall `0.566478 s`, native CPU `1.346263 s`, native
  peak RSS `408,944,640 B`; persistent artifacts `15,055,265 B`. Zero
  publication-recovery calls, truth/reveal/fresh-target/refit/MPS/GPU work.
- **Decision:** close the parent-zero-only 29-row operator and never replay
  lineage 16. The highest-ROI immediate successor is O1C-0077 residual-
  polarity staging: preserve rank order, but change the two ranked rescue
  originals `+131/-130` to falsifying `-131/+130` before constructing the
  existing contrast reader, and use fresh Page 4
  `b57e3091df7eca20137f4c63e3bc125aa8978c2ff183a7396de3a2a4a79acf33`
  in one target-free call. The exact 11-row falsifying set is the next stronger
  preemptor only if staging cannot redirect propagation. No K/rank/phase/
  horizon/seed/threshold/RAM/cap sweep.
- **Artifacts:** authoritative
  [`result`](O1C0076_APPLE8_CAUSAL_FRONTIER_RESULT_20260720.json), SHA-256
  `9459f80444b2dc196251623dfc1f59f014e6593b3b5cd7d8bbaaa5c62f0b671e`;
  [`interpretation`](O1C0076_APPLE8_CAUSAL_FRONTIER_INTERPRETATION_20260720.md);
  sealed
  [`capsule`](../runs/20260720_013632_O1C-0076_apple8-causal-frontier-v1/RUN.md),
  artifact-manifest SHA-256
  `875655a95a30a4f0df01e130a074b0b6a82b98c683575818ad5110cc6a6f1366`.
  Capsule `result.json` is byte-identical to the published result and all
  `35/35` manifest entries validate.

## O1C-0077 — APPLE8 residual-polarity staging

- **Started:** 2026-07-20T02:55:50+02:00.
- **Recorded:** 2026-07-20T02:56:38+02:00.
- **Source freeze/execution:** `d4f9b3aa066b22a38ead63d83cbb76b4ead673de`
  / `8eba8614fc9d19ef893a0e7f093737ed6b23dc68`.
- **Protocol:** preserve the complete O1C-0076 causal attic, immutable 255-row
  rank and fresh Page 4 `b57e3091…`. Change only source rank rows 224/226 from
  `+131/-130` to effective `-131/+130` before constructing the inherited
  release-contrast reader. Consume local 0 / lineage 17 once at exactly 128
  conflicts, with no retry, sweep, truth, reveal, refit, MPS or GPU.
- **Result:** `RESIDUAL_POLARITY_STAGING_MECHANISM_ONLY`. Effective originals
  `-131/+130` return at callbacks 225/227 and source contrasts `+131/-130`
  at 574/576. Native activation is true and trace changes
  `f64441a2…→706ad4fa…`. The sole call bills `128/128` conflicts, makes 884
  decisions and 4,754,555 propagations, and records zero safe prunes, emitted
  occurrences, globally novel clauses or model.
- **Reference displacement:** versus O1C-0076, decisions fall
  `2,288→884` (-61.36%) while propagations rise
  `2,890,144→4,754,555` (+64.51%). Minimum UB moves
  `14.67138759145431→14.656823218163392`, reducing the positive margin above
  `tau=14.606178797892962` by 22.33%, but remains above threshold and yields
  zero prune. Page 3 advances to Page 4, so these whole-call deltas are not a
  same-input counterfactual. The reader streams match through callback 224 and
  first diverge exactly on the planned callback-225 overlay; at parent fallback
  callback 256 the residual split improves from 18/11 to 23/6
  falsifying/rescue. This is causal trajectory control, not yet search-space
  gain.
- **Threshold boundary:** `tau` and `U(a)` share the compiled score metric,
  units and retained direction `S(k)>=tau`, but threshold and minimum UB have
  different statistic roles/populations. Strict `U(a)<tau` safely prunes only
  completions of that visited trail. Historical `7.973483108047071` belongs
  to O1C-0066 episode 1 and accompanies seven actual local prune events; it is
  neither global exhaustion nor O1C-0068, whose minimum is
  `12.8607806294803` and whose artifacts remain untouched.
- **Resources:** runner elapsed `48.2352461249975 s`, runner peak RSS
  `402,210,816 B`; native wall `0.838922 s`, CPU `1.600825 s`, native
  peak RSS `423,968,768 B`; persistent artifacts `15,291,549 B`.
- **Decision:** close the two-row operator and never replay lineage 17. Advance
  once to the already sealed 11-row falsifying prefix
  `130,-131,31874,63746,190565,190566,190569,191212,191213,191216,191234`
  on fresh Page 5 `07c73013…`. Activation requires all 11 rows consumed before
  the parent, all 11 falsifying at handoff with zero rescue skips, at least one
  exact prefix once-return and a new trace. Requiring 11 returns would wrongly
  reject causal propagation assigning later rows. Science still requires a safe
  prune, globally novel exact clause, formal exhaustion or public model.
- **Artifacts:** authoritative
  [`result`](O1C0077_APPLE8_RESIDUAL_POLARITY_STAGING_RESULT_20260720.json),
  SHA-256
  `8b87d7cdc39f6380a887b2e45d4879544ff88cd7c53e22f44876e46c334cf103`;
  [`interpretation`](O1C0077_APPLE8_RESIDUAL_POLARITY_STAGING_INTERPRETATION_20260720.md);
  sealed
  [`capsule`](../runs/20260720_025550_O1C-0077_apple8-residual-polarity-staging-v1/RUN.md),
  artifact-manifest SHA-256
  `6b8526c5eaa2c318d4eef1e8c4dc87e744307c95f30699a90e4444021d2dbece`.
  Capsule `result.json` is byte-identical to the published result and all
  `39/39` manifest entries validate.

## O1C-0078 — APPLE8 rescue-prefix preemption

- **Started:** 2026-07-20T06:55:05+02:00.
- **Recorded:** 2026-07-20T06:55:37+02:00.
- **Source freeze/execution:** `ced7e5917194362b84d44625f7f9f6484bb555ad`
  / `2840824b2aa482f30dfbd39060c200994fc09957`.
- **Protocol:** preserve the immutable attic, separate 202-clause rank source,
  inherited O1C-0077 stack and exact prefix
  `130,-131,31874,63746,190565,190566,190569,191212,191213,191216,191234`
  (signed-i32le `b5debc5f…`). Consume fresh Page 5 once at local 0 / lineage 18,
  requested 128 conflicts, with no retry, truth, reveal, refit, sweep, MPS or GPU.
- **Result:** `RESCUE_PREFIX_PREEMPTION_OPERATIONAL_TERMINAL`. The native call
  exits before returning a result with exact stderr
  `cadical_o1_joint_score_sieve_v16: backtrack-release guided assignment sign differs`
  and empty stdout. Requested conflicts are 128; actual and billed conflicts are
  unknown / `null`. There is no activation, trace, bound, solver-status, clause
  or model payload.
- **Narrow reachability fact:** v11 can throw this only for a rank row already
  marked returned. That bit is set after inherited parent `cb_decide` returns a
  ranked literal; O1C-0078 calls the parent only after consuming all 11 prefix
  rows. Complete-prefix consumption and parent handoff are therefore proven.
  At least one prefix once-return, zero rescue skips, all-falsifying handoff and
  changed trace are not proven. This is not qualified activation.
- **Input identity:** the bound plan/capsule identifies Page 5 as the fresh input
  and it is now burned. Conservative failure finalization leaves
  `no_science_input_sha256_reused=false` because postvalidation did not run;
  that fallback is not positive evidence that an input identity was reused.
- **Strongest code-path inference:** the proven state is one returned-ever,
  unreleased proposal plus a currently disappearing opposite-sign assignment.
  Empty stdout does not establish which layer created that counter-assignment.
  Nested readers most likely conflate proposal history with current signed
  assignment ownership; another reader, propagation or a later decision are
  possible routes, not observed facts.
- **Threshold clarification:** `tau=14.606178797892962` and minimum UB use the
  same compiled score metric/units/maximization direction, but not the same
  statistic/population. O1C-0066 episode 1's
  `7.973483108047071` is a minimum over visited partial trails. For each
  particular trail, admissibility plus strict `U(a)<tau` safely excludes only
  its descendants; this is not root/global exhaustion. O1C-0077's
  `14.656823218163392>tau` gives zero prunes; O1C-0078 has no UB result.
  O1C-0068 remains untouched at `12.8607806294803`.
- **Resources:** one call; runner elapsed `31.211805499973707 s`; native-failure
  elapsed `29.31788737498573 s`; native/watchdog peak RSS `404,815,872 B`;
  runner peak RSS `381,730,816 B`; persistent artifacts `12,137,843 B`.
- **Decision:** do not retry lineage 18 or Page 5. First reproduce the ownership
  conflict as a synthetic zero-science trace, then implement one explicit signed
  decision-instance arbiter. Derive fresh Page 6 / lineage 19 by burning Page 5
  without importing nonexistent native output; test the unchanged scientific
  prefix once only after the ownership gate.
- **Artifacts:** authoritative
  [`result`](O1C0078_APPLE8_RESCUE_PREFIX_PREEMPTION_RESULT_20260720.json),
  SHA-256
  `f72821443ed7e7dd80698a39288ff31f9c8f52a120bb745e713e3b23b1822fed`;
  [`interpretation`](O1C0078_APPLE8_RESCUE_PREFIX_PREEMPTION_INTERPRETATION_20260720.md);
  sealed
  [`capsule`](../runs/20260720_065505_O1C-0078_apple8-rescue-prefix-preemption-v1/RUN.md),
  artifact-manifest SHA-256
  `5d358863162a64f27d215fc4b91258c73194d2458f89d9dd7495bb1e05e50a69`.
  Capsule `result.json` is byte-identical to the published result and all
  `33/33` manifest entries validate.

## O1C-0079 — APPLE8 central decision ownership

- **Started/recorded:** 2026-07-20T08:57:38+02:00 /
  2026-07-20T08:58:18+02:00.
- **Execution commit:** `8b058cbfe62d93d0263a275f4081982f382a4355`.
- **Protocol:** after zero-science ownership fixtures and fresh Page-6
  reprojection, compose prefix, staged rank and live frontier under one typed
  level-bound decision owner. Consume local 0 / lineage 19 once at 128 requested
  conflicts, with unchanged public inputs, scorer, threshold, K256, seed and
  prefix; no retry, truth, reveal, refit, sweep, MPS or GPU.
- **Corrected result:**
  `DECISION_OWNERSHIP_QUALIFIED_PREFIX_MECHANISM_ONLY`; stop
  `qualified-prefix-activation-without-science-gain`. Operational ownership and
  qualified prefix activation pass; science gain fails.
- **Ownership evidence:** `549` proposals = `549` level bindings = `549`
  releases; `547` are confirmed and two are level-bound unobserved releases.
  Tokens 75/110 retire `-108/-112`; later `+108/+112` observations are foreign
  token 0. There are `9,966` foreign assignments, zero opposite assignments,
  zero live tokens and zero omitted events. Rank original/contrast each account
  for `254` releases; frontier initial/contrast each account for `16`.
- **Prefix evidence:** all 11 rows are consumed before the first non-prefix
  decision; nine bind and release, two are preassigned falsifying, zero are
  skipped as rescue. The central reader makes `1,587` callbacks, `549` nonzero
  and `1,038` zero. The returned trace differs from O1C-0077.
- **Science boundary:** minimum UB `18.742222666780805` is
  `4.136043868887843` above `tau=14.606178797892962`. Safe prunes, novel
  clauses, complete models, keys and other sub-256 progress are all zero.
  Decisions move `884→1,587` and propagations `4,754,555→468,611` (`-90.14%`)
  versus O1C-0077, but successive pages make those whole-call differences
  mechanism telemetry rather than a same-input science effect. O1C-0068 is
  untouched.
- **Work/resources:** exact requested/actual/billed conflicts `128/128/128`;
  native `176,794 us` wall / `994,976 us` CPU / `390,922,240 B` peak; runner
  `40.11452975 s` / `330,285,056 B` peak; complete command including preflight
  `80.96 s`; zero swaps.
- **Decision:** never retry Page 6 or lineage 19 and stop the qualified-prefix
  path without a science gain. This breadcrumb was consumed by O1C-0080's exact
  same-parent `U0/U1` crossing test on fresh Page 7; see its terminal entry
  below.
- **Artifacts:** immutable raw
  [`result`](O1C0079_APPLE8_DECISION_OWNERSHIP_RESULT_20260720.json), SHA-256
  `ce68d10eed83d9a0d90518c579f4e1841cd8a6791e4cd975d0d27a64bcc6251e`;
  [`zero-call erratum`](O1C0079_APPLE8_DECISION_OWNERSHIP_ZERO_CALL_ERRATUM_20260720.json);
  [`interpretation`](O1C0079_APPLE8_DECISION_OWNERSHIP_INTERPRETATION_20260720.md);
  sealed
  [`capsule`](../runs/20260720_085738_O1C-0079_apple8-decision-ownership-v1/RUN.md),
  artifact-manifest SHA-256
  `f7cd0de5ba58a59de913db88ba3e9ce2ae1b486a4e922700f65dff3aa5d39475`.

## 2026-07-20 — O1C-0079 publication-classification correction (non-attempt)

- **Defect:** the archived validator searched all serialized native text for
  `returned-ever`. It matched the positive descriptor
  `origin-row-level-token;never-returned-ever-plus-variable-sign`, set
  `old_returned_ever_runtime_absent=false`, and emitted raw classification
  `DECISION_OWNERSHIP_NO_ACTIVATION_NO_GAIN` despite complete positive ownership
  evidence.
- **Fix:** corrected validator commit
  `665ea8260ae7127baabc83af2fe208080f6f58f9` checks native/central parent schema,
  eligibility rule and assignment-notification rule by exact identity. Applying
  that predicate to the archived canonical evidence yields axes
  operational=`true`, qualified-prefix=`true`, science=`false`.
- **Archive boundary:** no result, capsule, gzip or manifest byte is modified.
  Native gzip/uncompressed SHA-256 is `ec75d6c…` / `acda128d…`; ownership is
  `6403d8a6…` / `87e64764…`. The correction makes zero solver, truth, reveal,
  target, refit, MPS or GPU calls.
- **Authority:** additive erratum SHA-256
  `b5c2465a532486aaf68a6a622f2312de29ec8a52ea6cea70c9d9c36f19985fa9`.
  The immutable raw result remains the historical publication output; the
  erratum supplies its corrected classification and stop reason.

## O1C-0080 — APPLE8 exact one-bit bound crossing

- **Started/recorded:** 2026-07-20T12:45:16+02:00 /
  2026-07-20T12:46:05+02:00.
- **Source/execution freezes:**
  `0c18e064ae792ee719db34ff702f249994f4aab4` /
  `9469c988375673c901be453e199078ad61c42c1c`.
- **Protocol:** consume fresh Page 7 / lineage 20 exactly once at 128 requested
  conflicts. At each parent callback, evaluate exact same-parent child bounds
  `U0/U1` for every eligible unassigned key coordinate without mutating solver
  state. Intervene only on a strict asymmetric threshold crossing or validated
  two-child closure. Public inputs, scorer, threshold, K256, seed and conflict
  budget remain fixed; no retry, truth, reveal, refit, sweep, MPS or GPU.
- **Result:** `BOUND_PROBE_OPERATION_ONLY`; stop
  `exact-probes-operated-without-crossing-or-science`. Exact probe operation
  passes; crossing activation and science gain fail.
- **Probe evidence:** `1,587` parent scans, `285,725` probes and `571,450`
  exact child-bound evaluations over all `255` eligible candidates. Every probe
  is `NEITHER_PRUNABLE`; all crossing/closure classes are zero. The full trace
  contains `285,725` events / `16,286,325 B`, SHA-256 `c6f6c2a9…`. Only the
  first `16,384` objects are retained; `269,341` omitted events are digest-bound
  and must not be reconstructed or used as measured values.
- **Minimum witness:** callback `413`, parent level `330`, probe `37,567`,
  coordinate index `252`, variable `115`,
  `U0=19.10564473318062`, `U1=18.464862193097684`. The minimum is
  `3.8586833952047215` above `tau=14.606178797892962`; every pre/post state hash
  is identical.
- **Science boundary:** zero bound proposals/bindings/releases, interventions,
  realized or fully emitted prunes, both-child closures, globally novel clauses,
  public models, keys or attacker-valid sub-256 gain. O1C-0080's child minimum is
  numerically `0.277360473683121` below O1C-0079's visited-parent minimum, but
  those are different statistics/populations and establish no improvement.
- **Threshold clarification:** `tau` and `U(a)` share score metric, units and
  maximization direction but are different statistic/population objects. Strict
  admissibility makes `U(a)<tau` a safe prune only for descendants of that
  visited trail. O1C-0066 episode 1's historical `7.973483108047071` belongs to
  its population and accompanies seven separately realized prunes; it is not a
  global bound or an O1C-0080 result. O1C-0080 has no child below threshold.
- **Work/resources:** exact requested/actual/billed `128/128/128`; native
  `6,803,373 us` wall / `7,618,434 us` CPU / `467,042,304 B` peak; effective
  watchdog headroom `36,274,176 B`; total `48.718023834 s`, runner CPU
  `40.98647 s`, runner peak `582,172,672 B`, persistent `14,998,858 B`.
- **Decision:** never retry Page 7 or lineage 20. The `+3.858683...` margin is
  not a genuine near crossing, so depth 2 is closed. Reuse the retained prefix
  target-free in O1C-0081: remove per-parent common mode from `d=U0-U1`, stream
  bounded O(256) coordinate residual moments/sign stability/surprise, separate
  belief orientation from query priority, and compare deterministic controls
  before defining any fresh Page-8/lineage-21 operator.
- **Artifacts:** authoritative
  [`result`](O1C0080_APPLE8_BOUND_CROSSING_RESULT_20260720.json), SHA-256
  `e2ceb375c2fb83469db8eb537459b223d8e7f63e4bb58882882f8cdd8bdb22a5`;
  [`interpretation`](O1C0080_APPLE8_BOUND_CROSSING_INTERPRETATION_20260720.md);
  sealed
  [`capsule`](../runs/20260720_124516_O1C-0080_apple8-bound-crossing-v1/RUN.md),
  artifact-manifest SHA-256
  `400b79b01ed54addbd99db53b2cf5ad36afd388a18d1435dcd7ef850c8532c44`.

## O1C-0081 — Target-free bound-differential census

- **Verified/recorded:** 2026-07-20T13:02:41+02:00.
- **Protocol:** load only O1C-0080's sealed one-bit reader evidence by exact
  gzip/raw bytes and SHA-256. Analyze the `16,384` retained event objects from
  calls `1..74`; treat the remaining `269,341` events only as committed
  count/bytes/digest metadata and exclude the separately serialized global
  minimum witness. Make zero solver, target, truth, reveal, refit, science, MPS
  or GPU calls.
- **Result:** `TARGET_FREE_BOUND_DIFFERENTIAL_MECHANISM_CENSUS`. Raw
  `d=U0-U1` has mean `0.435558404488658` and is positive in
  `15,601/16,384` events (`95.220947%`), exposing a dominant common polarity
  rather than a posterior.
- **Centered field:** within-parent median subtraction and MAD scaling produce
  `8,172` positive / `8,172` negative / `40` zero residuals, mean
  `-0.006465018506553668`. Eligibility is frozen at at least `37/74` parent
  observations before ranking; this excludes sparse 10–12-sample spikes.
- **Persistent candidate:** variable `185`, count `73`, centered mean
  `-2.752744217128212`, directional stability `1.0`, robust-z mean
  `-10.738855030935364`, query-priority score `91.75281760473375`.
- **Controls:** one deterministic within-parent cyclic permutation preserves the
  global value multiset but lowers maximum priority to `3.0906512561469452`,
  priority correlation `-0.028412595664496245`, top-16 overlap 3. This is one
  control, not a p-value. The temporal 37/37-parent split has centered-mean
  correlation `0.8538130771826461`, sign agreement `0.8110599078341014` and
  top-16 overlap variables `{33,129,170,185}`; the second half is explicitly a
  capped prefix, not a balanced sample.
- **State/resources:** packed 256-coordinate bank `24,576 B` plus one-parent
  median/MAD scratch `4,096 B`, total `28,672 B` and O(256) in stream length.
  Deterministic verification takes `0.23 s` real / `0.22 s` user / `0.01 s`
  system with maximum RSS `169,885,696 B`.
- **Claim boundary:** mechanism evidence supports query priority only. Neither
  raw nor centered sign is mapped to a hidden key bit; key-bit claims, entropy
  reduction, science gain and recovery remain zero.
- **Decision:** activate O1C-0082. Reproduce the state/rank online, select the
  coordinate by centered residual priority and use its current lower-UB child
  only as a target-free failure-first/proof-mining action. Compose typed
  one-shot ownership/release before at most one fresh Page-8/lineage-21 call.
- **Artifacts:** canonical
  [`JSON`](O1C0081_BOUND_DIFFERENTIAL_CENSUS_20260720.json), SHA-256
  `666854f8ba323fcbf100d86457fbc4eaa3cb3b6bab12d9e47982f4b28a86a389`;
  [`report`](O1C0081_BOUND_DIFFERENTIAL_CENSUS_20260720.md); sealed zero-solver
  [`capsule`](../runs/20260720_130241_O1C-0081_bound-differential-census-v1/RUN.md).

## O1C-0082 — APPLE8 live parent-centered proof mining

- **Executed/recorded:** 2026-07-20T14:30:11+02:00 through
  2026-07-20T14:30:55+02:00.
- **Protocol:** consume fresh Page 8 SHA-256 `89e085e7…`, local episode 0 and
  lineage 21 exactly once at seed 0 / 128 requested conflicts. Import the sealed
  O1C-0081 24,576-byte coordinate bank, maintain 4,096 bytes of parent scratch,
  choose the highest persistent centered-priority coordinate and return only its
  current lower-UB child as a one-shot failure-first proof-mining action. Keep
  belief orientation disabled. Zero truth/target/reveal/refit/MPS/GPU calls.
- **Result:** `PARENT_CENTERED_NOVEL_CLAUSE_GAIN`; operational activation and
  science gain both pass. The reader scans 512 parents, returns exactly 255
  one-shot actions over the complete score-observed key-coordinate population,
  and confirms all 255. The action literals are 151 positive / 104 negative;
  nine later release, none is unobserved and none coincides with an already
  pending threshold clause.
- **Exact work:** 33,106 probes / 66,212 child-bound evaluations; every direct
  child pair is still `NEITHER_PRUNABLE` and the selected direct-child minima
  range `18.73032392446294..259.3541483754725`. The guided descendant search
  nevertheless reaches minimum UB `13.019691682287633 <
  tau=14.606178797892962` and emits 257 safe trail-threshold cuts.
- **Durable science:** all 257 emitted no-goods are new to active Page 8 and,
  by exact canonical-clause comparison, new to the complete prior causal-attic
  union. They contain 743,129 literals; witness scores range
  `13.019691682287633..14.556639837436045`, all strictly below tau; aggregate
  SHA-256 `bcc424b009ff132348d5ac73227162395853d894c68ced65f9cd6494c3c0868d`.
- **Zero-call clause geometry:** all `257` clauses contain all `255` action
  coordinates. Sequence `1..247` has fixed original polarity; tail sequence
  `248..255` is `[100,55,66,153,49,24,90,21]` and realizes all `2^8=256`
  key-projection orientations exactly once plus one additional distinct clause
  at the all-original key pattern. The agreement histogram is
  `247:1,248:8,249:28,250:56,251:70,252:56,253:28,254:8,255:2`. The common
  signed intersection is `2,764` literals (`247` key + `2,517` internal);
  `2,870` variables are common, while `106` switch sign.
- **Resolution/core boundary:** the projected cube has `1,024` Hamming-1 edges
  and `1,032` clause-pairs including the duplicate projection. It yields zero
  non-tautological simple resolvents: every pair has `6..23` other complementary
  non-pivot literals (median `10`, mean `12.25`). Exact grouped common-core
  `U=18.66656376905567` is `+4.0603849711627085` above
  `tau=14.606178797892962`; deleting assignments can only increase `U`.
  Therefore the audit provides no prefix closure, key recovery, tail-free
  no-good, resolution compression or prunable common-core subset. Core SHA-256
  is `9aa383f819d1aa4b1216937ee341aa6a773d1d3456e1ea622494ef1a4345ea06`.
  Solver/native/target/truth/reveal calls were all zero.
- **Capacity terminal:** Page 8 starts with 256 clauses. Adding the 257th new
  clause would create 513 combined clauses, one above the sealed 512-clause
  active-vault cap. The native terminator therefore stops fail-closed at status
  `UNKNOWN` after only 9 actual/billed conflicts, leaving 119 requested
  conflicts unused. No next combined vault is serialized; the complete emitted
  clause set remains archived in the capsule.
- **Resources:** 512 decisions, 3,209,096 propagations; native wall
  `0.778217 s`, CPU `1.572724 s`, peak RSS `320,897,024 B`; runner wall
  `43.43645295800525 s`. Final priority-bank SHA-256 `05b8acf3…`.
- **Claim boundary:** no public model, key, closure, direct certified one-bit
  crossing, attacker-valid entropy estimate or domain-size estimate. O1C-0080
  and O1C-0082 use different pages/operators and are not a matched causal
  ablation; the sharp 0→257 exclusion change is therefore a high-value
  mechanism result, not isolated effect size.
- **Decision:** burn Page 8 / lineage 21 permanently. O1C-0083 has ingested
  all 257 clauses into the external causal attic and derived one deterministic
  bounded Page-9 projection with capacity headroom. Implemented and sealed
  explicit `next_active_limit=255` is the minimal one-slot sacrifice:
  `255` clauses / `721,187` literals / `2,885,959 B`, SHA-256
  `8c3b8cc33badd4aa23920caabc5ea3fc5006675d93805578b74b2b20788c8204`,
  categorized `roots=4`, `pinned=43`, `new_debt=208`, leaving `257` clause
  slots rather than hard-inheriting `256` and leaving `256`. No production call
  or intent exists. Continue from the final priority bank on fresh lineage 22
  only after a dedicated live-continuation parser and full preflight are sealed.
  Do not replay, raise RAM blindly or treat action sign as a key posterior.
- **Artifacts:** authoritative
  [`result`](O1C0082_APPLE8_PARENT_CENTERED_RESULT_20260720.json), SHA-256
  `013692cf836e594c8580734e0c95a9f0dd18ad7536c457274a1fe5684df1ad4f`;
  [`interpretation`](O1C0082_APPLE8_PARENT_CENTERED_INTERPRETATION_20260720.md);
  sealed
  [`capsule`](../runs/20260720_143008_461948_O1C-0082_apple8-parent-centered-v1/RUN.md),
  artifact-manifest SHA-256
  `3256a85e1095ffeaee349d3248035cb53470b1921abd58dd230e1617696134e6`.

## O1C-0083 — APPLE8 causal-attic Page-9 rollover preparation

- **Prepared/recorded:** `2026-07-20T15:31:57+02:00` (`Europe/Berlin`). Code
  commit `ddb9368c0a2f5cf469148c30748c416ace805225`; capacity API commits
  `b9eff33` and monotone fix `65c122b`.
- **Protocol:** reconstruct O1C-0082's sealed parent from result SHA-256
  `013692cf836e594c8580734e0c95a9f0dd18ad7536c457274a1fe5684df1ad4f`,
  capsule-manifest SHA-256 `3256a85e1095ffeaee349d3248035cb53470b1921abd58dd230e1617696134e6`
  and telemetry SHA-256 `9c7705591948e1f3b4ee1589cf431c8bd9a5844bad670ddb1c713c4d1d3e5445`;
  ingest all 257 emitted clauses, advance residency with explicit
  `next_active_limit=255`, and publish atomically with zero solver/native/science/
  target/truth/reveal/refit calls.
- **Result:** `CAUSAL_ATTIC_PAGE9_ROLLOVER_PREPARED`; zero-call enabling and
  mechanism gain only, not new cryptanalytic/key/entropy/domain gain. New chunk
  SHA `19e29482…` is 257 clauses / 743,129 literals / 2,973,735 B, with every
  occurrence new and unique. The attic becomes 13 chunks / 807 unique clauses /
  815 occurrences / 9 strict relations / 801 undominated clauses.
- **Page 9:** fresh SHA `8c3b8cc3…`, 255 clauses / 721,187 literals /
  2,885,959 B, categories 4 roots + 43 pinned + 208 new debt. Headroom is 257
  clauses / 878,813 literals / 5,502,649 B. Page 9 / lineage 22 are not burned;
  no intent or production call exists.
- **Continuation gate:** bank SHA `05b8acf3…` is 24,576 B as 256x96-byte records,
  255 eligible, variable 241 zero-count and maximum evolved count 575. Receipt
  `e3512587…` is 51,949 B and byte-validates the bank. It is incompatible with
  the fresh 74-parent seed parser; the future runner must accept the live
  continuation digest and receipt.
- **Audit:** common-core SHA `9aa383f8…`, 2,764 literals, exact grouped
  `U=18.66656376905567 > tau=14.606178797892962` by
  `4.0603849711627085`; nonprunable. Focused tests 8 passed in 90.91 s;
  historical suite 120 passed in 162.13 s; Ruff/Pyright clean.
- **Decision:** support `H-PARENT-CENTERED-ATTIC-ROLLOVER-087` at preparation level. Activate
  `H-PARENT-CENTERED-COMPOUNDING-088`: build and preflight a live-continuation-
  bank-capable Page-9 runner, freeze every hash, then authorize at most one fresh
  lineage-22 call. Accept novel clauses, closure/model/key, or attacker-valid
  entropy/domain gain. No replay or cap sweep.
- **Artifacts:** authoritative [result](O1C0083_APPLE8_CAUSAL_ROLLOVER_RESULT_20260720.json),
  [interpretation](O1C0083_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md),
  [config](../configs/o1c83_apple8_causal_rollover_v1.json), and sealed
  [manifest](o1c83_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json)
  SHA-256 `b8a829a642159640a10cc553c6c27e5312cae4fbda8f75975688c6d14afe7dda`.

## O1C-0084 — APPLE8 parent-centered Page-9 continuation

- **Started:** `2026-07-20T16:26:10.201735+02:00`; **recorded:**
  `2026-07-20T16:26:29.631899+02:00` (`Europe/Berlin`).
- **Protocol:** validate the O1C-0083 manifest, unchanged 807-clause attic,
  Page 9, evolved `05b8acf3…` bank and `e3512587…` state receipt; persist one
  local-0 / lineage-22 intent; then issue at most one seed-0 native call at 128
  requested conflicts with no retry, reveal, target/truth input, refit, MPS or
  GPU use.
- **Preflight:** passed before intent. The production executable was frozen at
  `1,696,712 B`, SHA-256 `1ba38064…`, after being linked with
  `-Wl,-no_uuid`. Intent SHA-256 is
  `89483dda835275adba37a3cbb9099c12590cf26f439913eb4d91bbd6c912d20c`.
- **Terminal result:** `PARENT_CENTERED_CONTINUATION_OPERATIONAL_TERMINAL`, stop
  `burned-terminal-failure-no-retry`. Darwin `dyld` rejected the executable for
  a missing `LC_UUID` load command. One adapter/native process call was issued
  and consumed, but native `main` and CaDiCaL solver construction were never
  reached; no native JSON/stdout returned. Actual and billed conflicts are
  `null`.
- **Science boundary:** no priority-state update, probe/action/bound telemetry,
  prune, clause, model, key, closure, entropy or domain result exists. Science
  gain is false because execution never began. This is a build-transport
  failure, not a cryptanalytic negative and not evidence against O1C-0082.
- **State boundary:** persisted intent burns Page 9 / lineage 22 permanently.
  Never retry or replay it. The attic remains 807 unique clauses and the
  continuation bank remains exact SHA `05b8acf3…`; no O1C-0084 output exists to
  ingest.
- **Hypothesis:** refute `H-PARENT-CENTERED-COMPOUNDING-088` operationally at
  its launch gate, while leaving its cryptanalytic proposition untested.
  Activate `H-PARENT-CENTERED-PAGE10-COMPOUNDING-089`.
- **Next action:** derive fresh Page 10 from the unchanged attic and bank. Build
  once without `-Wl,-no_uuid`, seal the observed dynamic executable hash before
  intent, and require a non-science `--help` smoke on those exact bytes. Heavy
  checks protect irreversible Page/provenance/atomicity gates; reversible
  hygiene is one focused pass. After the burn gate passes, make the real call
  without a comfort-control cycle. Track pre-burn defect yield and shrink after
  2–3 no-find milestones; 66.35-second preparation is provenance cost, not
  solver-resource progress.
- **Resources:** runner wall `19.430220374983037 s`, CPU
  `18.90933000000001 s`; child user/system
  `0.0006740000000000634/0.001696000000000003 s`. These are build/loader costs,
  not solver work.
- **Artifacts:** authoritative
  [result](O1C0084_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA-256
  `4ae1238203ef10c03a1dd325242ccb59bd0f8f67c0b93fa5debd95259c7f7b96`;
  [interpretation](O1C0084_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md);
  sealed
  [capsule](../runs/20260720_162606_777761_O1C-0084_apple8-parent-centered-continuation-v1/RUN.md),
  artifact-manifest SHA-256
  `811ad89955b383c4ac1303fc3f510c4169278e19cec73d465adf7a76e65cc2bf`.

## O1C-0085 — APPLE8 parent-centered Page-10 continuation

- **Started:** `2026-07-20T17:04:30.283656+02:00`; **recorded:**
  `2026-07-20T17:04:54.424693+02:00` (`Europe/Berlin`).
- **Protocol:** validate the O1C-0084 terminal receipt, unchanged 807-clause
  attic, fresh 254-clause Page 10, live `05b8acf3…` bank and `e3512587…`
  receipt; build once with the normal Darwin UUID, seal the observed executable
  and require exact-byte `--help`; persist one local-0 / lineage-23 intent; then
  issue at most one seed-0 native call at 128 requested conflicts with no retry,
  reveal, target/truth input, refit, MPS or GPU use.
- **Preflight:** passed before intent. The focused suite caught a wrong `_seed_`
  adapter path, which was corrected to the sealed v24 direct call before burn;
  no extra comfort-control cycle followed. The launchable executable is
  `1,696,712 B`, SHA `b37cc3b4…`; exact-byte help smoke returned zero with
  `169 B` stdout SHA `701fc730…` and empty stderr. Intent SHA-256 is
  `18607add506d55a3b3286b3954415a5d6a65c3760aa0fe0dedd82ec10cea3114`.
- **Terminal result:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`, stop
  `globally-novel-clause`, native status `0` / `UNKNOWN`. Exact work is
  requested/actual/billed `128/128/128`, `430` decisions and `5,389,742`
  propagations. The run fully emits `23` trail-upper-bound no-goods / `67,130`
  literals, all new to Page 10 and globally novel against the 807-clause attic;
  witness UBs are `13.63202340517244..14.595345982194171`, all below
  `tau=14.606178797892962`.
- **Science boundary:** the base sieve records `threshold_prunes=23` and emits
  all 23 safe local trail-prune clauses. The separate action-crossing counter is
  `actual_certified_prunes=0`: `255` confirmed failure-first actions make
  `32,840` probes / `65,680` child evaluations, but no realized certified action
  crossing. Science gain is exact global clause novelty only; key/model,
  closure and attacker-valid entropy/domain gain remain zero.
- **State boundary:** Page 10 enters at 254 clauses / 718,295 literals /
  2,874,387 B. A 277-clause / 785,425-literal / 3,142,999 B next vault is
  available, SHA `21c53865…`; no capacity stop occurs. The final 24,576-byte
  bank evolves to SHA `2c0c4ccb…`. Page 10 / lineage 23 are burned and must
  never be retried or replayed.
- **Hypothesis:** support
  `H-PARENT-CENTERED-PAGE10-COMPOUNDING-089` for continued globally novel
  exact-exclusion gain, not for key polarity, closure, entropy or recovery.
  Activate `H-PARENT-CENTERED-PAGE11-ROLLOVER-COMPOUNDING-090`.
- **Next action:** ingest all 23 clauses into the immutable attic with zero
  solver work, bind the evolved `2c0c4ccb…` bank, and derive a fresh bounded
  Page-11 projection with explicit headroom. After parser/source/executable/
  help-smoke/intent seals pass, authorize at most one fresh successor call. Do
  not replay Page 10 or change the operator/cap/RAM without a measured cause.
- **Resources:** native wall `1.398980 s`, CPU `2.130116 s`, peak RSS
  `358,400,000 B`; runner wall `24.141075249994174 s`, CPU `21.846302 s`;
  exactly one native solver call.
- **Artifacts:** authoritative
  [result](O1C0085_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA-256
  `d65fcaa76caa50905b5061b99cdf3ea10841449bdec6e9d20344e17bbe1e2ca4`;
  [interpretation](O1C0085_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md);
  sealed
  [capsule](../runs/20260720_170426_298664_O1C-0085_apple8-parent-centered-continuation-v1/RUN.md),
  artifact-manifest SHA-256
  `c6f4cb50ab5e7b0e57afbe5bbaccf53106008094be824c35bb7f849a8d4be492`.

## O1C-0086 — APPLE8 parent-centered Page-11 continuation

- **Started:** `2026-07-20T18:12:16.473483+02:00`; **recorded:**
  `2026-07-20T18:12:54.951542+02:00` (`Europe/Berlin`).
- **Protocol:** atomically validate the 830-clause attic, fresh 254-clause Page
  11, `2c0c4ccb…` live bank and canonical state receipt; build native v22 once
  with normal Darwin UUID, seal and help-smoke those exact executable bytes;
  persist one local-0 / lineage-24 intent; then issue exactly one seed-0 call at
  128 requested conflicts with no retry, reveal, target/truth input, refit, MPS
  or GPU use.
- **Preflight:** one focused static/config pass and one real sealed CLI preflight
  passed with 3.27 GB available RAM and no sibling solver. All 25 source seals,
  Page/manifest/bank/receipt identities and 830-clause novelty baseline matched.
  No second comfort-control cycle ran.
- **Terminal result:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`, stop
  `globally-novel-clause`, native status `0` / `UNKNOWN`. Work is
  requested/actual/billed `128/131/131`, with conflict-limit overshoot 3,
  `1,009` decisions and `2,617,401` propagations. The run fully emits `202`
  trail-upper-bound no-goods / `546,864` literals.
- **Independent novelty:** the emitted set contains 202 distinct clause hashes;
  the prior attic contains 830 distinct hashes; sorted-set intersection is
  exactly zero. All 202 are `source=trail_upper_bound` and `classification=new`.
  Witness UBs are `8.269907850393242..14.604191886555723`, all strictly below
  `tau=14.606178797892962`; closest margin is `0.00198691133723905`.
- **Science boundary:** `threshold_prunes=202` is the safe trail-UB path. The
  separate action counter is `actual_certified_prunes=0`: `255` failure-first
  actions made `100,038` exact probes without a realized one-bit crossing.
  Science gain is exact global clause novelty only; no key/model/closure or
  attacker-valid entropy/domain gain is claimed.
- **State boundary:** a direct next vault is available at 456 clauses /
  1,265,745 literals / 5,064,995 B, SHA `bdac04a2…`; capacity did not stop the
  call. The 24,576-byte bank evolves to `658fd285…`. Page 11 / lineage 24 are
  burned and must never be retried or replayed.
- **Hypothesis:** support
  `H-PARENT-CENTERED-PAGE11-ROLLOVER-COMPOUNDING-090`; activate
  `H-PARENT-CENTERED-PAGE12-ROLLOVER-COMPOUNDING-091`.
- **Next action:** ingest all 202 clauses with zero solver work, bind the evolved
  bank and derive fresh bounded Page 12 / lineage 25 with explicit headroom.
  Then reuse the unchanged live mechanism for at most one fresh sealed call;
  never replay Page 11 or blindly raise cap/RAM.
- **Resources:** native wall `1.566374 s`, CPU `2.329425 s`, peak RSS
  `399,785,984 B`; runner wall `38.4777073750156 s`; exactly one native call.
- **Artifacts:** authoritative
  [result](O1C0086_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA-256
  `535b8fa095013d4b87cadfc5e54e62698a21ab285d92becfbba88dc9c6f0ee6e`;
  [interpretation](O1C0086_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md);
  sealed
  [capsule](../runs/20260720_181212_319263_O1C-0086_apple8-parent-centered-continuation-v1/RUN.md),
  artifact-manifest SHA-256
  `d4ff926b1c2183ca2c70b499acd9e3aa00e9c6575aee43479dc6238e690953fb`.

## O1C-0087 — APPLE8 Page-12 causal rollover preparation

- **Recorded:** `2026-07-20T18:39+02:00` (`Europe/Berlin`).
- **Protocol:** with zero native/science calls, ingest all 202 fully emitted
  O1C-0086 clauses into the immutable causal attic, bind the exact final
  `658fd285…` live bank and `e5ffda54…` state receipt, then deterministically
  project fresh bounded Page 12 / lineage 25 with explicit capacity accounting.
- **Result:** all 202 occurrences are unique and globally novel against the
  prior 830-clause union. The new chunk is 202 clauses / 546,864 literals /
  2,188,455 B, SHA `d5338ef8…`. The attic reaches 15 chunks / 1,032 unique /
  1,040 occurrences / 10 strict relations / 1,025 undominated.
- **Page 12:** 254 clauses / 681,054 literals / 2,725,423 B, SHA `44205f81…`.
  Composition is five structural roots, 43 pinned core, 202 new debt and four
  recycled; all O1C-0086 clauses are resident. Headroom is 258 clauses /
  918,946 literals / 5,663,185 B. Clause slots prove capacity for 256 actions
  plus two; literal and byte safety for unknown future emissions are not claimed.
- **State:** the 24,576-byte bank and 52,009-byte receipt match exactly; 255
  coordinates are eligible and variable 241 is the sole zero record. The
  fresh-seed parser is incompatible by design; live continuation is mandatory.
- **Claim boundary:** `CAUSAL_ATTIC_PAGE12_ROLLOVER_PREPARED`; enabling/mechanism
  only. Native solver/science/target/truth/reveal/refit/MPS/GPU calls are zero.
  No intent exists and Page 12 / lineage 25 remain unburned and unauthorized.
- **Defect yield:** the focused gate caught inherited Page-11 writer delegation
  reapplying old seals. O1C-0087 now validates its own contract before the
  existing atomic low-level writer; only the failed test target was rerun. A
  malformed 63-character parent digest was also rejected before publication.
- **Next action:** finish Page-12-specific native/adapter/runner seals around the
  unchanged one-shot operator, then issue at most one lineage-25 call after one
  real preflight. Do not replay Page 11, rearm crossing actions or raise caps.
- **Artifacts:** [interpretation](O1C0087_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md)
  and canonical
  [manifest](o1c87_page12_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json),
  SHA-256
  `64427e4861507e373cc02b52b9c0f2d25d62f26cf9362af681b9bc90ef4a57b6`.

## O1C-0088 — APPLE8 parent-centered Page-12 continuation

- **Started:** `2026-07-20T19:00:40.615684+02:00`; **recorded:**
  `2026-07-20T19:01:26+02:00` (`Europe/Berlin`).
- **Protocol:** validate the complete 1,032-clause attic, fresh 254-clause Page
  12, `658fd285…` live bank and canonical state receipt; build native v23 once
  with normal Darwin UUID, seal and help-smoke those exact executable bytes;
  persist one local-0 / lineage-25 intent; then issue exactly one seed-0 call at
  128 requested conflicts with no retry, reveal, target/truth input, refit, MPS
  or GPU use.
- **Preflight:** one focused native/adapter/runner gate and one real sealed CLI
  preflight passed with zero solver calls, capsules or intents. Production
  followed immediately; no repeated comfort-control cycle ran.
- **Terminal result:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`, stop
  `globally-novel-clause`, native status `0` / `UNKNOWN`. Work is
  requested/actual/billed `128/55/55`, leaving 73 conflicts unused, with `570`
  decisions and `2,598,280` propagations. The call fully emits `259`
  trail-upper-bound no-goods / `744,973` literals.
- **Independent novelty:** the emitted set contains 259 distinct clause hashes;
  the prior attic contains 1,032 distinct hashes; sorted-set intersection is
  exactly zero. All 259 are `source=trail_upper_bound` and globally new.
  Witness UBs are `13.374795503825057..14.605893028674872`, all strictly below
  `tau=14.606178797892962`; closest margin is
  `0.0002857692180899818`.
- **Science boundary:** `threshold_prunes=259` is the safe trail-UB path. The
  separate action counter is `actual_certified_prunes=0`: `255` failure-first
  actions made `33,413` exact probes / `66,826` child evaluations without a
  realized one-bit crossing. Science gain is exact global clause novelty only;
  no key/model/closure or attacker-valid entropy/domain gain is claimed.
- **State boundary:** the complete harvest is archived. A combined successor
  vault is unavailable only because `254+259=513`, exactly one above the
  512-clause cap; no pending or partial clause exists. The 24,576-byte bank
  evolves to `0203de9f…`, with receipt `9ecec7df…`. Bank conservation closes at
  `182,368→215,781`, delta `33,413`, equal to both probe count and outcome
  counters; variable 241 remains the sole zero record. Page 12 / lineage 25 are
  burned and must never be replayed.
- **Hypothesis:** support
  `H-PARENT-CENTERED-PAGE12-ROLLOVER-COMPOUNDING-091`; activate
  `H-PARENT-CENTERED-PAGE13-ROLLOVER-COMPOUNDING-092`.
- **Next action:** ingest all 259 clauses with zero solver work, bind the evolved
  bank and derive fresh bounded Page 13 / lineage 26 at the minimal active limit
  253. Do not replay Page 12, rearm crossing actions or raise cap/RAM to avoid a
  one-slot overflow.
- **Resources:** native wall `0.792959 s`, CPU `1.544974 s`, peak RSS
  `369,213,440 B`; runner wall `41.791541 s`; exactly one native call.
- **Artifacts:** authoritative
  [result](O1C0088_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA-256
  `f1f6807c99951eff9a274a882753e5d18867b56490de2f5dbd9646bf0cbe4ba0`;
  [interpretation](O1C0088_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md);
  sealed
  [capsule](../runs/20260720_190040_615684_O1C-0088_apple8-parent-centered-continuation-v1/RUN.md),
  artifact-manifest SHA-256
  `8ae16f758ee4c5e1f489c7f9c5d40d2dc001037a9b215ca60f973432af953f84`.

## O1C-0089 — APPLE8 Page-13 causal rollover preparation

- **Recorded:** `2026-07-20T19:27+02:00` (`Europe/Berlin`).
- **Protocol:** with zero native/science calls, ingest all 259 fully emitted
  O1C-0088 clauses into the immutable causal attic, bind the exact final
  `0203de9f…` live bank and `9ecec7df…` state receipt, then deterministically
  project fresh bounded Page 13 / lineage 26 at minimal active limit 253.
- **Result:** all 259 occurrences are unique and globally novel against the
  prior 1,032-clause union. The new chunk is 259 clauses / 744,973 literals /
  2,981,119 B, SHA `d02b2ca0…`. The attic reaches 16 chunks / 1,291 unique /
  1,299 occurrences / 10 strict relations / 1,284 undominated. The prior union
  and relation set are exact prefixes; the new burst adds no subsumption pair.
- **Page 13:** 253 clauses / 711,355 literals / 2,846,623 B, SHA `4c1b7d5a…`.
  Composition is five structural roots, 43 pinned core and 205 new debt. All
  259 new clauses remain in the attic; 205 are resident and 54 nonresidents are
  explicitly hash/index recorded. Headroom is 259 clauses / 888,645 literals /
  5,541,985 B. Clause slots prove capacity for 256 actions plus three; literal
  and byte safety for unknown future emissions are not claimed.
- **State:** the 24,576-byte bank and 52,009-byte receipt match exactly; 255
  coordinates are eligible and variable 241 remains the sole zero record.
  Aggregate count is 215,781; variable 21 has maximum count 1,752. The
  fresh-seed parser is incompatible by design; live continuation is mandatory.
- **Claim boundary:** `CAUSAL_ATTIC_PAGE13_ROLLOVER_PREPARED`; enabling/mechanism
  only. Native solver/science/target/truth/reveal/refit/MPS/GPU calls are zero.
  No intent exists and Page 13 / lineage 26 remain unburned and unauthorized.
- **Cross-burst decision:** O1C-0085/86/88 clauses per 1,000 probes rise
  `0.7004→2.0192→7.7515`; all cross-burst clause/witness intersections and
  subsumption counts are zero. O1C-0088 is capacity-censored. Preserve the
  unchanged one-shot action operator for the next single call.
- **Next action:** finish Page-13-specific native/adapter/runner seals around the
  unchanged operator, then issue at most one lineage-26 call after one real
  preflight. Do not replay Page 12, change actions, rearm crossings or raise
  caps. Diversity residency is predeclared only for a zero-novelty outcome.
- **Validation:** focused 9-case gate passed; Ruff clean; Pyright zero errors and
  warnings. Atomic publication revalidated all ten final artifact seals.
- **Artifacts:** [interpretation](O1C0089_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md),
  [cross-burst audit](O1C0088_PAGE12_CROSS_BURST_CAUSAL_AUDIT_20260720.md) and
  canonical
  [manifest](o1c89_page13_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json),
  SHA-256
  `467e519df281db4fc10de9223195dfedba9fd51edc93b40883f59fd3821e29ec`.

## O1C-0090 — APPLE8 parent-centered Page-13 continuation

- **Started:** `2026-07-20T19:56:21.829149+02:00`; **recorded:**
  `2026-07-20T19:57:03.181268+02:00` (`Europe/Berlin`).
- **Protocol:** validate the complete 1,291-clause attic, fresh 253-clause Page
  13, `0203de9f…` live bank and canonical receipt; build native v24 once with
  normal Darwin UUID, seal/help-smoke those exact executable bytes; persist one
  local-0 / lineage-26 intent; then issue exactly one seed-0 call at 128
  requested conflicts with no retry, reveal, target/truth input, refit, MPS or
  GPU use.
- **Preflight:** focused native/adapter/runner gates passed. A coordination race
  issued two read-only CLI preflights instead of one; both returned zero solver
  calls, capsules and intents. No further preflight ran and production followed
  exactly once.
- **Terminal result:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`, stop
  `globally-novel-clause`, native status `0` / `UNKNOWN`. Work is
  requested/actual/billed `128/46/46`, leaving 82 conflicts unused, with 540
  decisions and 1,369,570 propagations. The call fully emits 260
  trail-upper-bound no-goods / 743,794 literals.
- **Independent novelty:** the emitted set contains 260 distinct clause and
  witness hashes; the prior attic contains 1,291 distinct hashes; sorted-set
  intersection is exactly zero. All clauses are new `trail_upper_bound` rows.
  Witness UBs are `13.057051120644449..14.605986705470585`, all strictly below
  `tau=14.606178797892962`; closest margin is
  `0.0001920924223774989`.
- **Science boundary:** `threshold_prunes=260` is the safe trail-UB path. The
  separate action counter is `actual_certified_prunes=0`: 255 failure-first
  actions made 33,890 exact probes / 67,780 child evaluations without a
  realized one-bit crossing. Science gain is exact global clause novelty only;
  no key/model/closure or attacker-valid entropy/domain gain is claimed.
- **State boundary:** the complete harvest is archived. A combined successor
  is unavailable only because `253+260=513`, exactly one above the 512-clause
  cap; no pending or empty clause exists. The bank evolves to `715bfbc2…`, with
  receipt `4e13df32…`. Conservation closes at `215,781→249,671`, delta
  33,890, equal to probe and outcome counts; child evaluations are exactly
  twice that number. Variable 241 remains the sole zero record. Page 13 /
  lineage 26 are burned and must never be replayed.
- **Hypothesis:** support
  `H-PARENT-CENTERED-PAGE13-ROLLOVER-COMPOUNDING-092`; activate
  `H-PARENT-CENTERED-PAGE14-ROLLOVER-COMPOUNDING-093`.
- **Next action:** ingest all 260 clauses with zero solver work, bind the evolved
  bank and derive fresh bounded Page 14 / lineage 27 at active limit 252. Do not
  replay Page 13, rearm crossings or raise caps.
- **Resources:** native wall `0.661900 s`, CPU `1.418933 s`, peak RSS
  `381,517,824 B`; runner wall `41.3517715 s`; exactly one native call.
- **Artifacts:** authoritative
  [result](O1C0090_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA-256
  `7089f78809de90007a4914f0cdaebeef7491d04a46871d05e8a2598e30676886`;
  [interpretation](O1C0090_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md);
  sealed
  [capsule](../runs/20260720_195618_030937_O1C-0090_apple8-parent-centered-continuation-v1/RUN.md),
  artifact-manifest SHA-256
  `d4088eddb3cf671b908ebbc2d19e6e0159eac149b4b882bb21cca62635df1df0`.

## O1C-0091 — APPLE8 Page-14 causal rollover

- **Recorded:** `2026-07-20` (`Europe/Berlin`).
- **Protocol:** ingest the complete O1C-0090 harvest and evolved live state with
  zero solver work; derive fresh Page 14 / lineage 27 at active limit 252;
  publish only as an atomic, byte-sealed bundle.
- **Terminal result:** `CAUSAL_ATTIC_PAGE14_ROLLOVER_PREPARED`. All 260 clauses /
  743,794 literals are preserved as unique new occurrences. The attic reaches
  17 chunks / 1,551 unique clauses / 1,559 occurrences / 13 strict relations /
  1,541 undominated.
- **Fresh page:** 252 clauses / 704,145 literals / 2,817,779 B, SHA
  `00a5a4a7…`, with exact 260-clause headroom. Categories are 8 structural
  roots + 43 pinned core + 201 new debt.
- **Residency:** 190/260 newest clauses are resident and 70 explicit
  nonresidents remain in the attic; three missing clauses are dominated by new
  resident subsumers. Fourteen prior nonresidents return, 40 remain missing,
  and 107 undominated clauses across history were never resident.
- **State:** bank `715bfbc2…` and receipt `4e13df32…` match exactly; aggregate
  count 249,671, maximum 2,180 at variable 15, sole zero variable 241.
- **Claim boundary:** enabling/mechanism only. Native solver/science/target/
  truth/reveal/refit/MPS/GPU calls are zero; no intent exists and Page 14 /
  lineage 27 remain unburned.
- **Validation:** 10 focused tests; Ruff clean; Pyright zero errors; all nine
  payload seals and manifest independently revalidated.
- **Next action:** bind unchanged native v25 / adapter v28 / O1C-0092 runner,
  then one owned preflight and at most one fresh lineage-27 call. No Page-13
  replay, cap growth, action change or comfort control.
- **Artifacts:** [interpretation](O1C0091_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md)
  and canonical
  [manifest](o1c91_page14_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json),
  SHA-256
  `e46ca7373bc3a94efc30dcd309728005e3bee8b93983dc2c396f45bd487dd458`.

## O1C-0092 — APPLE8 parent-centered Page-14 continuation

- **Started:** `2026-07-20T20:56:59.306771+02:00`; **recorded:**
  `2026-07-20T20:57:41.789278+02:00` (`Europe/Berlin`).
- **Protocol:** validate the complete 1,551-clause attic, fresh 252-clause Page
  14, `715bfbc2…` live bank and canonical receipt; build native v25 once, seal
  and help-smoke the exact executable bytes; persist one local-0 / lineage-27
  intent; then issue exactly one seed-0 call at 128 requested conflicts with no
  retry, reveal, target/truth input, refit, MPS or GPU use.
- **Preflight:** the combined focused gate passed 60/60 tests plus Ruff and
  Pyright. Exactly one real CLI preflight returned zero solver calls, capsules
  and intents; production then ran exactly once.
- **Terminal result:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`, stop
  `globally-novel-clause`, native status `0` / `UNKNOWN`. Work is
  requested/actual/billed `128/10/10`, leaving 118 conflicts unused, with 521
  decisions and 2,074,835 propagations. The call fully emits 261
  trail-upper-bound no-goods / 756,414 literals.
- **Independent novelty:** 261 distinct clause hashes and 261 distinct witness
  hashes have exact intersection zero with all 1,551 prior attic clauses.
  Witness UBs are `11.553303084092308..14.038279700095462`, all strictly below
  `tau=14.606178797892962`; minimum/median margins are
  `0.5678990977975005/1.4443174838336663`.
- **Science boundary:** `threshold_prunes=261` is the safe trail-UB path. The
  separate direct-action field remains `actual_certified_prunes=0`: 255
  failure-first actions made 33,398 probes / 66,796 child evaluations without
  a realized action crossing. Science gain is exact global clause novelty only;
  no key/model/closure/posterior or attacker-valid entropy/domain gain follows.
- **State boundary:** the harvest is complete and archived. A combined successor
  is unavailable only because `252+261=513`, exactly one above the 512-clause
  cap. Bank conservation closes at `249,671→283,069`, delta 33,398 equal to
  probes and outcomes; the bank evolves to `97a325c9…`, receipt `1c69bb32…`,
  and variable 241 remains the sole zero record. Page 14 / lineage 27 are burned.
- **Structural audit:** the 256 equal-length tail rows share a 2,780-literal core
  and their 118 changing signs are exact copies/complements of nine key axes.
  A conservative lossless quotient reduces literal-entry accounting
  `756,414→47,514` (`15.9198131077x`, `93.7185192236%`). This is representation,
  not inference: zero non-tautological simple resolvents exist and the vault
  family alone has no key-only consequence.
- **Hypothesis:** support
  `H-PARENT-CENTERED-PAGE14-ROLLOVER-COMPOUNDING-093`; activate
  `H-PARENT-CENTERED-PAGE15-ROLLOVER-COMPOUNDING-094` and
  `H-PAGE14-NINE-AXIS-QUOTIENT-095`.
- **Next action:** O1C-0093 ingests all 261 clauses with zero solver work and
  derives fresh Page 15 / lineage 28 at active limit 251. O1C-0094 separately
  round-trips the quotient exactly. Never replay Page 14 or raise caps/RAM.
- **Resources:** native wall `0.701334 s`, CPU `1.472248 s`, peak RSS
  `377,815,040 B`; runner wall `42.482507042 s`; exactly one native call.
- **Artifacts:** authoritative
  [result](O1C0092_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA-256
  `04c4d7673898dd35d9c613ed0f1676dd8f3a60f01b04167b02660b93adfcc16c`;
  [interpretation](O1C0092_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md),
  [five-burst audit](O1C0092_PAGE14_CROSS_BURST_CAUSAL_AUDIT_20260720.md),
  [nine-axis audit](O1C0092_PAGE14_NINE_AXIS_QUOTIENT_AUDIT_20260720.md), and
  sealed
  [capsule](../runs/20260720_205659_306771_O1C-0092_apple8-parent-centered-continuation-v1/RUN.md),
  artifact-manifest SHA-256
  `b91e23706c1a019c30f4de016f4f78e8da3494416e9a5fc69043b5c2fb890eae`.

## O1C-0093 — APPLE8 Page-15 causal rollover

- **Recorded:** `2026-07-20T21:38:20+02:00` (`Europe/Berlin`).
- **Protocol:** ingest all 261 O1C-0092 clauses and evolved live state with zero
  solver work; derive fresh Page 15 / lineage 28 at active limit 251; publish
  only as an atomic byte-sealed bundle.
- **Terminal result:** `CAUSAL_ATTIC_PAGE15_ROLLOVER_PREPARED`. The attic grows
  to 18 chunks / 1,812 unique clauses / 1,820 occurrences / 14 relations /
  1,801 undominated; prior union and relations remain exact prefixes.
- **Fresh page:** 251 clauses / 710,463 literals / 2,843,047 B, SHA
  `71f4b544…`; categories 9 roots + 43 pinned + 199 new debt. Exact clause
  headroom is 261, five beyond the 256 action coordinates.
- **Residency:** 160/261 newest clauses are resident and 101 explicit
  nonresidents remain in the attic; one missing clause is dominated by the sole
  new relation `1554→1553`, and 100 are undominated. Historical never-resident-
  undominated shrinks `107→67`; combined new plus historical debt is 167.
- **State:** bank `97a325c9…` and receipt `1c69bb32…` remain byte-exact; total
  count 283,069, maximum 2,675 at variable 15, sole zero variable 241.
- **Claim boundary:** enabling/mechanism only. Native solver/science/preflight/
  target/truth/reveal/refit/MPS/GPU calls are zero; no intent exists and Page 15
  / lineage 28 remain unburned.
- **Validation:** one focused 10-case reconstruction gate, Ruff clean, Pyright
  zero errors; all ten published artifacts independently byte/hash verified.
- **Next action:** bind native v26, adapter v29 and O1C-0095 runner, then one
  owned preflight and at most one fresh lineage-28 call. No Page-14 replay, cap
  growth, action change or comfort control.
- **Artifacts:** [interpretation](O1C0093_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md)
  and [manifest](o1c93_page15_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json),
  SHA-256
  `187f09309b2d866549441d713f29bfed696c140f5c5a99536001c889f5836a24`.

## O1C-0094 — Page-14 lossless nine-axis quotient

- **Recorded:** `2026-07-20T21:40:29+02:00` (`Europe/Berlin`).
- **Protocol:** validate the sealed O1C-0092 vault/result/manifest; factor the
  occurrence ledger into a shared core, explicit prefix residuals and nine-axis
  tail; reconstruct every row from quotient state only; reject core, map,
  codeword and witness-bit mutations. No solver or target/truth input.
- **Terminal result:** `LOSSLESS_NINE_AXIS_COMPRESSION_QUOTIENT`. All 261 clause
  identities, all 261 witness identities, row order, multiplicity and aggregate
  `dad38833…` round-trip exactly.
- **State:** 2,709 shared literals, five explicit prefix residuals, 2,780 tail-
  core literals, 118 one-axis copy/complement tags, 256 nine-bit codewords and
  exact f64 witness bits. Packed retained quotient is 18,034 B; maximum row
  scratch is 11,732 B and maximum streaming decoder state is 29,766 B.
- **Compression:** conservative literal-entry accounting is
  `756,414→47,514`, saving 708,900 (`93.7185192236%`, `15.9198131077x`). The
  canonical audit JSON is 31,029 B, SHA `0f6eb084…`.
- **Logical boundary:** compression only. Zero CNF copy/complement equivalences,
  key bits, entropy/domain reduction or logical substitutions are claimed. The
  later cheap screen checks 218 violating polarities for 109 real mappings and
  certifies `0/218`; do not spend a Page on that route.
- **Validation:** 10 tests in 3.85 s, Ruff clean, Pyright zero errors/warnings;
  capsule seals exact. Zero solver/preflight/target/truth/reveal/refit/public-
  verification/MPS/GPU calls.
- **Artifacts:** [result](O1C0094_PAGE14_NINE_AXIS_QUOTIENT_RESULT_20260720.json),
  [interpretation](O1C0094_PAGE14_NINE_AXIS_QUOTIENT_INTERPRETATION_20260720.md),
  and [capsule](../runs/20260720_214029_O1C-0094_page14-nine-axis-quotient-zero-call-v1/RUN.md),
  result SHA-256
  `0bc68cb220386239b5dd046a8578777825dca88b6c7a2dfa8bd70be822fdc9a2`,
  artifact-manifest SHA-256
  `5f9fe066ac9a7c7871ca9a1118a77c8bebd95eda1f8f88eae79c63984e59a216`.

## O1C-0095 — APPLE8 parent-centered Page-15 continuation

- **Started:** `2026-07-20T22:00:56.648042+02:00`; **recorded:**
  `2026-07-20T22:01:17.757888+02:00` (`Europe/Berlin`).
- **Protocol:** validate the complete 1,812-clause attic, fresh 251-clause Page
  15, `97a325c9…` live bank and `1c69bb32…` receipt; persist one local-0 /
  lineage-28 intent; issue exactly one seed-0 call at 128 requested conflicts
  with no retry, replay, reveal, target/truth input, refit, MPS or GPU use.
- **Pre-burn gate:** 65/65 focused tests passed. Native v26, adapter v29 and the
  runner were separately sealed, but the gate lacked one composition test that
  feeds actual native-v26 JSON through adapter-v29 schema validation.
- **Terminal result:** `PARENT_CENTERED_CONTINUATION_OPERATIONAL_TERMINAL`, stop
  `burned-terminal-failure-no-retry`. Native v26 runs the solver to completion,
  exits 0 and yields parsed JSON. Adapter v29 then throws
  `joint-score-sieve-v29 priority seed fields differs` because native includes
  `source_priority_state_receipt_sha256` and
  `source_priority_state_receipt_bytes` while adapter `_SEED_FIELDS` omits
  them. Stdout and a science result are not persisted.
- **Measurement boundary:** one call and the 128-conflict request are consumed;
  actual/billed conflicts remain `null`. No auditable action/probe/bound/prune/
  clause/model/key/closure/entropy result survives. `science_gain=false` marks
  absent transport, not an inert cryptanalytic operator.
- **State boundary:** Page 15 / lineage 28 are burned permanently. The attic
  remains 1,812 unique clauses / 1,820 occurrences / 14 relations / 1,801
  undominated; bank `97a325c9…` and receipt `1c69bb32…` remain exact. Import no
  O1C-0095 output and never retry Page 15.
- **Hypotheses:** close H094 at its operational contract gate only; its
  cryptanalytic proposition remains untested. Activate H096: zero-call fresh
  Page 16 / lineage 29, exact producer→consumer contract regression including
  both receipt fields, then one fresh unchanged call.
- **Resources:** wall `21.10997600000701 s`, CPU `19.494059999999998 s`, child
  user/system `1.4725379999999997/0.06852799999999998 s`; one native call.
- **Artifacts:** authoritative
  [result](O1C0095_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA-256
  `7838ce882a696ce932b36fa11af190aaff0ee0a7673e12bbfdac1b272b2e8c93`;
  [interpretation](O1C0095_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md);
  sealed
  [capsule](../runs/20260720_220052_433697_O1C-0095_apple8-parent-centered-continuation-v1/RUN.md),
  artifact-manifest SHA-256
  `10c2b0f2f2745bb2a101c116d1ecf9af5c090cf627bf334d96f01e46998d26a6`;
  intent SHA-256
  `089d65e7270f579c78d5d4ac15d1987cc18d82566ed233039d9e2030b3cb0bad`.

## O1C-0096 — Page-16 zero-call transport recovery

- **Recorded:** `2026-07-20T22:35:36+02:00` (`Europe/Berlin`).
- **Protocol:** validate O1C-0095's complete terminal capsule and failure
  receipt, regenerate O1C-0093's last certified state byte-for-byte, import no
  discarded O1C-0095 output, and project fresh Page 16 / lineage 29 with zero
  solver work at unchanged active limit 251.
- **Prepared state:** Page 16 is 251 clauses / 707,566 literals / 2,831,459 B,
  SHA `fb3b5669…`; categories are 9 structural roots + 43 pinned + 167 new debt
  + 32 recycled. Headroom is 261 clauses / 892,434 literals / 5,557,149 B.
- **Residency:** all 167 previously never-resident-undominated clauses are
  admitted as new debt, leaving exactly zero residual debt. The activation
  ledger grows `16→17` while retaining the prior ledger as an exact prefix.
- **State boundary:** attic stays 18 chunks / 1,812 unique / 1,820 occurrences /
  14 strict relations / 1,801 undominated. Bank `97a325c9…` and receipt
  `1c69bb32…` are byte-identical. There is no new chunk, clause, priority update
  or imported O1C-0095 native JSON.
- **Claim boundary:** zero-call transport/residency preparation only. Native
  solver, native preflight, science, intent, target, truth-key, reveal and refit
  counts are zero. Page 16 / lineage 29 is fresh and unburned; no new key,
  clause, closure or attacker-valid entropy/domain claim follows.
- **Hypothesis:** H096 remains active with its preparation half achieved. Bind
  O1C-0097 to the exact manifest/Page/bank/receipt and require an actual native-
  output→adapter regression covering both source receipt fields before one
  fresh unchanged lineage-29 call.
- **Validation:** 8/8 focused tests in 0.38 s; Ruff clean; Pyright zero errors/
  warnings. Atomic bundle 10 files / 3,682,821 B; manifest 6,414 B. Published
  commit `bbd756f` is pushed to `main`.
- **Artifacts:** [interpretation](O1C0096_PAGE16_TRANSPORT_RECOVERY_INTERPRETATION_20260720.md)
  SHA-256
  `c23bdb2791557d909d8d928d717f5f393aa3599794f11aeab5d123d16d37f85a`;
  [manifest](o1c96_page16_transport_recovery_seed_20260720/transport-recovery-preparation-manifest.json)
  SHA-256
  `68d42b0f4cfaaf8a5b03f4b61515a8032860623dd5517fc87dac87b087a1c7b7`.

## O1C-0097 — APPLE8 parent-centered Page-16 continuation

- **Started:** `2026-07-20T22:46:43.192925+02:00`; **recorded:**
  `2026-07-20T22:47:24.306887+02:00`; **additive audit closed:**
  `2026-07-20T22:58:48+02:00` (`Europe/Berlin`).
- **Protocol:** validate fresh Page 16 / lineage 29, manifest `68d42b0f…`,
  unchanged `97a325c9…` bank and `1c69bb32…` receipt; persist one intent and
  issue exactly one seed-0, tau-identical, 128-conflict call through the repaired
  native-v27 / adapter-v30 contract. No retry, replay, target/truth input, reveal,
  refit, MPS or GPU use.
- **Terminal result:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`, stop
  `globally-novel-clause`. Requested/actual/billed conflicts are `128/21/21`,
  with 533 decisions and 2,835,645 propagations.
- **Mechanism:** 255 failure-first actions make 33,243 probes. Direct certified
  crossings remain zero. The trail-UB path records 263 threshold prunes and
  fully emits 263 clauses; 262 are active-Page-new and globally novel against
  the complete 1,812-clause baseline.
- **Audit closure:** the 263 emitted occurrences contain 262 unique clauses.
  Indices 6/7 are the sole run-internal duplicate: both contain 2,859 literals,
  witness `UB=13.293490727958314` and clause SHA-256
  `d479f1335c455aa61873154205c94b1a98cb050a0851fc8df65a5ed536baee2f`.
  The duplicated clause is absent from Page 16 and the prior attic, so all 262
  unique clauses are globally new. Under `tau=14.606178797892962`, all 263
  witnesses are strict `U<tau`: minimum `12.444402499433698`, median
  `13.715761374687974`, maximum `14.600199452723347`, closest margin
  `0.005979345169615513`.
- **State:** bank evolves `97a325c9…→8100bccf…`. The 12,555,982-byte native
  stdout and 12,555,454-byte parsed result are both persisted, closing O1C-0095's
  producer/consumer failure. Exact bank census is `283,069→316,312`, delta
  `+33,243`; all 255 eligible records evolve and variable 241 remains the sole
  zero coordinate. The 52,011-byte output priority-state has SHA-256
  `050551fc658de62b54b7856996fba0418194c3c2f2608e04a8e9ccc2f51fedad`.
  Page 16 / lineage 29 is burned permanently.
- **Claim boundary:** science gain is exact global clause novelty only. No key,
  model, closure, posterior or attacker-valid entropy/domain gain follows.
- **Hypothesis/next:** H096 supported. Zero-call O1C-0098 must serialize the
  immutable 262-clause / 745,152-literal / 2,981,847-byte chunk, append all 263
  occurrences and preserve the evolved `8100bccf…` bank. This predicts attic
  totals 2,074 unique / 2,083 occurrences / 9 duplicate occurrences. Use active
  limit 249: it preserves a duplicate-free 263-clause successor exactly at the
  observed ceiling; 250 would overflow and 248 lacks an empirical basis. No
  operator, tau, 128-conflict request,
  cap, RAM or residency pivot.
- **Resources:** native wall `0.771569 s`, CPU `1.501722 s`, peak RSS
  `378,994,688 B`; runner wall `41.114287083008094 s`; exactly one call.
  Authoritative result commit `a925b7c` is pushed to `main`.
- **Artifacts:** authoritative
  [result](O1C0097_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA-256
  `19b47ac6512c073d8f2b646d864d81cedfa8f1c2b2a9999f974c119779ae79e3`;
  [interpretation](O1C0097_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md);
  sealed
  [capsule](../runs/20260720_224639_665221_O1C-0097_apple8-parent-centered-continuation-v1/RUN.md),
  artifact-manifest SHA-256
  `b7d8712b2ade9e5b75ff0d2f76c11907fbcafb3f01cf6e260e82303c08ff0f42`.

## O1C-0098 — Page-17 zero-call causal rollover

- **Recorded:** `2026-07-20T23:38:45+02:00` (`Europe/Berlin`).
- **Protocol:** validate O1C-0097's sealed result/capsule, append every one of
  its 263 emitted occurrences to the immutable causal attic, carry the exact
  evolved bank/receipt and derive fresh Page 17 / lineage 30 at active limit
  249. No solver, native preflight, intent, target/truth, reveal or refit call.
- **Ingestion:** the 263 occurrences map to 262 globally novel unique clauses /
  745,152 literals. Emission 7 exactly duplicates emission 6. The immutable
  2,981,847-byte chunk has SHA `c5e9c357…`.
- **Attic:** 19 chunks / 2,074 unique clauses / 5,835,680 literals /
  23,351,207 B / 2,083 occurrences / 9 duplicate occurrences / 14 strict
  relations / 2,063 undominated. The prior union and relations remain exact;
  updated union SHA is `fbe18682…`.
- **Prepared state:** Page 17 is 249 clauses / 693,183 literals / 2,773,919 B,
  SHA `0c25ce47…`, with 9 roots + 43 pinned + 197 new debt. Headroom is 263
  clauses / 906,817 literals / 5,614,689 B. Of the 262 newest unique clauses,
  197 are resident and 65 new undominated clauses remain explicit nonresidents.
- **Forward ROI:** active limit 249 is the largest projection covering a
  duplicate-free 263-clause successor at the observed ceiling (`249+263=512`).
  It displaces one additional ordinary debt clause relative to 250; 248 has no
  observed greater-than-263 basis. Literal/byte future safety is not claimed.
- **Live state:** 24,576-byte bank `8100bccf…` and 52,011-byte receipt
  `050551fc…` are byte-identical to O1C-0097 output. Aggregate evolved count is
  316,312 across 255 eligible records; variable 241 remains the sole zero.
- **Claim boundary:** `CAUSAL_ATTIC_PAGE17_ROLLOVER_PREPARED`; enabling bounded
  representation/state gain only. No new science clause, key, model, closure,
  posterior or attacker-valid entropy/domain claim. Page 17 / lineage 30 is
  fresh, unburned and unauthorized.
- **Hypothesis/next:** H096 remains supported; H097 is active with preparation
  achieved. Finish and seal O1C-0099's in-progress code gate against the exact
  manifest/Page/bank/receipt, then one owned preflight and at most one unchanged
  seed-0, tau-identical, 128-conflict lineage-30 call. Never replay Page 16.
- **Validation:** 7/7 focused tests in 440.44 s; Ruff, Pyright and diff check
  clean. Atomic bundle 10 files / 6,720,938 B; manifest 18,785 B.
- **Artifacts:** [interpretation](O1C0098_PAGE17_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md)
  and [manifest](o1c98_page17_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json),
  SHA-256
  `ba7ad5d9417542d62725ab588dea4a85bc7eff8847f5276bf79a847f44c5470d`;
  source SHA-256
  `6476f883e978c98208227a609a5c6bf4b985109490d410a93c2103b8de6b04d6`;
  focused-test SHA-256
  `4dfbfcdd67b9e06f19c04083f6c0ba8254d302cee633ab8be9492e22c9bb118e`.

## O1C-0099 — APPLE8 parent-centered Page-17 continuation

- **Started/recorded:** `2026-07-21T00:40:05.191277+02:00` /
  `2026-07-21T00:40:25.076700+02:00`.
- **Protocol:** consume Page 17 / local 0 / lineage 30 exactly once with the
  unchanged seed-0, tau and 128-conflict parent-centered operator. Burn occurs
  on persisted intent; retry and replay are forbidden.
- **Terminal:** native v28 exits 1 after `19.82277620799141 s` with empty stdout
  and exact stderr `decision ownership event cap exceeded`. Runner wall is
  `19.8852734999964 s`; one call is consumed, requested conflicts are 128 and
  actual/billed conflicts are `null`. Page 17 / lineage 30 is burned.
- **Classification:** `PARENT_CENTERED_CONTINUATION_OPERATIONAL_TERMINAL` with
  `science_gain=false`. No action/probe/bound/prune/clause/model/key/closure or
  attacker-valid entropy/domain result survived, so this is neither a
  cryptanalytic negative nor gain.
- **Root cause:** ownership telemetry has a fixed 65,536-event vector and records
  every assignment notification. O1C-0097 already retained 47,005 events, of
  which 46,231 (`98.35%`) were non-claiming `FOREIGN_ASSIGNMENT` rows. The
  vector is not read by solver decisions, priority, bounds or clause generation,
  but the callback exception makes partial state inadmissible.
- **State boundary:** import no O1C-0099 output. The certified 19-chunk /
  2,074-clause O1C-0098 attic, bank `8100bccf…` and receipt `050551fc…` remain
  exact. O1C-0100 must reproject them with zero calls onto fresh Page 18 and
  carry only the exact terminal-failure receipt.
- **Artifacts:** authoritative
  [result](O1C0099_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  SHA `2f60c3dc…`; [interpretation](O1C0099_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260721.md);
  [capsule](../runs/20260721_004001_986566_O1C-0099_apple8-parent-centered-continuation-v1/RUN.md),
  33-entry manifest SHA `93fdb7eb…`.

## O1C-0100 — Page-18 zero-call telemetry recovery

- **Recorded:** `2026-07-21T01:28:49+02:00` (`Europe/Berlin`).
- **Protocol:** regenerate O1C-0098's ten certified source artifacts byte-exact,
  validate O1C-0099's sealed terminal/capsule/intent/invocation/empty-stdout/
  stderr contract, import only its failure receipt as provenance, and reproject
  the unchanged attic/bank with no emissions onto fresh Page 18 / lineage 31 at
  active limit 249. Zero native preflights, solver/science calls, intents,
  target/truth reads, reveals or refits.
- **Prepared state:** Page 18 is 249 clauses / 669,910 literals / 2,680,827 B,
  SHA `5d89bbe0…`, with 9 roots + 43 pinned + 65 new debt + 132 recycled.
  All 65 prior never-resident undominated clauses are admitted; residual debt
  is zero. Headroom is 263 clauses / 930,090 literals / 5,707,781 B.
- **State boundary:** attic remains 19 chunks / 2,074 unique / 5,835,680
  literals / 23,351,207 B / 2,083 occurrences / 9 duplicates / 14 relations /
  2,063 undominated. Bank `8100bccf…` and receipt `050551fc…` are byte-exact.
  No O1C-0099 clause, priority update, native stdout or partial state is imported.
- **Bounded successor:** new ownership telemetry retains at most 256 live tokens
  and 1,024 owned lifecycle rows; non-claiming observations become exact counts
  plus a canonical streamed digest. A 1,000,000-foreign-event stress has no abort
  or retained-row growth and matches an independent digest; 12/12 focused
  lifecycle/digest/cap tests pass.
- **Classification:** `PAGE18_TELEMETRY_RECOVERY_PREPARED`; representation/state
  enabling only. No new science clause, prune, model, key, posterior, closure or
  attacker-valid entropy/domain reduction. Page 18 / lineage 31 is fresh,
  unburned and unauthorized.
- **Validation:** 11 deep preparation tests passed in 428.39 s; the final five
  negative-path additions passed in the 10-test quick subset in 0.20 s. Ruff,
  Pyright and diff checks were clean. Atomic bundle is 10 files / 3,658,593 B.
- **Hypothesis/next:** H100 preparation achieved. Complete the versioned O1C-0101
  native producer, v3-aware adapter and burn-on-intent runner against the exact
  manifest/Page/bank/receipts. Then one focused serialized contract gate, one
  zero-call preflight and the sole unchanged seed-0/tau/128-conflict Page-18 call.
- **Artifacts:** [interpretation](O1C0100_PAGE18_TELEMETRY_RECOVERY_INTERPRETATION_20260721.md)
  and [manifest](o1c100_page18_telemetry_recovery_seed_20260721/telemetry-recovery-preparation-manifest.json),
  SHA `c0050ae0…`; source/test SHAs `dc7cbb12…` / `5c6e6523…`.

## O1C-0101 — APPLE8 bounded Page-18 continuation

- **Started/recorded:** `2026-07-21T01:44:29.921311+02:00` /
  `2026-07-21T01:45:09.282363+02:00`.
- **Protocol:** after one passing zero-call preflight, consume Page 18 / local 0 /
  lineage 31 exactly once with unchanged seed 0, tau and requested conflicts 128.
  Persisted intent burns Page 18; retry/replay is forbidden.
- **Result:** native status 0 at exact `128/36/36`; 551 decisions / 2,673,681
  propagations. The base sieve fully emits 264 distinct clauses / 766,686
  literals, all globally novel against both Page 18 and the complete 2,074-clause
  attic. Aggregate SHA is `07add4a7…`; witness range is
  `13.048284076065023..14.603277314545787 < tau`, closest margin
  `0.0029014833471752155`.
- **Actions/state:** 255 confirmed failure-first proof-mining actions make 33,222
  exact probes; certified action crossings remain zero. Bank evolves
  `8100bccf…→a8e137b1…`; aggregate count `316,312→349,534`, delta exactly
  `+33,222`. Receipt is 52,013 B, SHA `30d25ec8…`.
- **Bounded production telemetry:** 72,656 total ownership events = 774 retained
  lifecycle + 71,882 compacted nonclaims. The real call exceeds O1C-0099's old
  cap by 7,120 without abort; 255 proposals/bindings/confirms, 9 releases,
  246 live and zero pending tokens reconcile exactly. Digest `7e9b4f41…` is
  integrity only, not science.
- **Classification:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`. Exact
  global-clause novelty and bounded-streaming production gain only; no key,
  model, native closure, posterior or attacker-valid entropy/domain reduction.
- **Post-result breadcrumb:** exhaustive zero-call single-pivot analysis finds
  four direct resolvents plus one Gen-2 resolvent, then a fixed point. Full
  closure is 5 clauses / 14,519 literals / 58,287 B, SHA `74cc718b…`; the
  undominated antichain is 3 clauses / 8,689 literals, SHA `291cab4b…`.
  O1C-0102 must certify these as derived logical consequences in a separate
  namespace, never as fake native occurrences.
- **Resources:** native wall `0.757172 s`, CPU `1.479916 s`, peak RSS
  `368,689,152 B`; runner wall `39.361120249988744 s`; exactly one call.
- **Artifacts:** [result](O1C0101_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260721.json),
  SHA `4237dd1e…`; [interpretation](O1C0101_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260721.md);
  [capsule](../runs/20260721_014426_614942_O1C-0101_apple8-parent-centered-continuation-v1/RUN.md),
  43-entry manifest SHA `9d5d97db…`.

## O1C-0102 — Page-19 certified-resolution rollover

- **Recorded:** `2026-07-21T03:11:49+02:00`.
- **Protocol:** perform one atomic zero-call ingestion of all 264 O1C-0101
  native occurrences; keep the exact five-clause resolution proof in a separate
  derived namespace; compose fresh Page 19 from emitted residents plus only the
  three-clause undominated derived antichain. No intent or science authorization.
- **Result:** emitted attic reaches 20 chunks / 2,338 unique clauses / 2,347
  occurrences / 9 duplicates / 14 strict relations / 2,327 undominated. The
  separate derived closure is 5 clauses / 14,519 literals / 58,287 B, SHA
  `74cc718b…`; its resident overlay is 3 clauses / 8,689 literals / 34,959 B,
  SHA `291cab4b…`.
- **Page/state:** fresh Page 19 / lineage 32 contains 245 emitted + 3 derived
  clauses: 248 clauses / 702,343 literals / 2,810,555 B, SHA `3857519d…`, with
  264 clause slots. Bank `a8e137b1…` and receipt `30d25ec8…` remain byte-exact.
  Global novelty is the union of 2,338 emitted plus all five derived identities,
  total 2,343; the two nonresident derived clauses remain known.
- **Classification:** `PAGE19_CERTIFIED_RESOLUTION_OVERLAY_PREPARED`. The five
  clauses are certified logical consequences but not native emissions, new
  witnesses, a key/model/posterior, or attacker-valid domain/entropy reduction.
- **Calls/resources:** zero preflight/solver/science/intent/target/truth/reveal/
  refit calls. Exact bundle 13 files / 7,461,805 B; Page 19 unburned.
- **Hypothesis/next:** H102 preparation achieved; outcome remains active. Bind
  O1C-0103 to manifest `9e3e2dd8…` and the full 2,343-identity registry, run one
  focused contract gate and zero-call preflight, then consume lineage 32 once.
- **Artifacts:** [interpretation](O1C0102_PAGE19_CAUSAL_ROLLOVER_INTERPRETATION_20260721.md);
  [manifest](o1c102_page19_causal_rollover_seed_20260721/causal-rollover-preparation-manifest.json),
  8,012 B / SHA `9e3e2dd8…`.

## O1C-0103 — APPLE8 closure-guided Page-19 continuation

- **Started/recorded:** `2026-07-21T03:38:42.786226+02:00` /
  `2026-07-21T03:39:22.194838+02:00`.
- **Protocol:** after one passing zero-call preflight, consume Page 19 / local 0 /
  lineage 32 exactly once with unchanged seed 0, tau and requested conflicts
  128. The full 2,343-identity emitted/derived registry participates in global
  novelty. Persisted intent burns Page 19; retry/replay is forbidden.
- **Native result:** requested/actual/billed `128/18/18`; 536 decisions /
  2,309,137 propagations. The base sieve emits 266 occurrences / 758,651
  literals, comprising 265 unique clauses / 755,792 literals. Every unique
  identity is globally novel against the prior registry and Page 19. Occurrence
  16 is the sole duplicate of occurrence 15. Canonical global-new aggregate is
  `a83f7fe3…`.
- **Witnesses/actions:** all 266 trail-upper-bound witnesses are strict below tau,
  with `13.489287958513712..14.527068249200102` and closest safe margin
  `0.07911054869286005`. All 255 eligible actions confirm and make 33,180 exact
  same-parent probes / 66,360 child evaluations; certified action crossings
  remain zero.
- **Live state:** bank evolves `a8e137b1…→c0db45c1…`; aggregate count grows
  `349,534→382,714`, exactly `+33,180`. The 52,015-byte receipt is `f025fffa…`.
  Of 25,283 ownership events, 774 lifecycle rows are retained and 24,509
  nonclaims are compacted; 246 tokens remain live and zero pending.
- **Post-result exact closure:** a zero-call census checks all 655,875 Gen-1
  pairs, yielding 52 unique direct resolvents. Gen 2 adds 32; Gen 3 returns only
  known Gen-1 clauses, proving the fixed point. The 84-clause closure is 239,208
  literals / 957,359 B, SHA `f351b4d6…`; its 52-clause undominated overlay is
  147,752 literals / 591,407 B, SHA `44175f53…`. The overlay strictly subsumes
  65 unique O1C-0103 native clauses. The next exact logical registry is 2,692
  identities: 2,603 native + 5 prior derived + 84 newly derived.
- **Classification:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`.
  This supports H102 at exact exclusion and closure-guided compounding level.
  It is not key recovery, a complete model, CNF-entailment, posterior, native
  closure, certified action crossing or attacker-valid entropy/domain reduction.
- **Capacity/resources:** direct retention misses only the clause cap:
  `248+265=513`. All emissions survive for zero-call rollover. Native wall/CPU
  are `0.722232 s` / `1.446457 s`, peak RSS 372,883,456 B; runner wall
  `39.40847479100921 s`; exactly one call.
- **Hypothesis/next:** H102 supported. O1C-0104 must append the 265 native
  identities, preserve the 84 new proof identities separately, carry bank and
  receipt, and compose the then-fresh Page 20 / lineage 33 at active limit 247. Never
  replay Page 19 or count a resolvent as a native occurrence.
- **Artifacts:** [result](O1C0103_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260721.json),
  SHA `35592420…`; [interpretation](O1C0103_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260721.md);
  [capsule](../runs/20260721_033839_385873_O1C-0103_apple8-parent-centered-continuation-v1/RUN.md),
  46-entry manifest SHA `7b8801f4…`.

## O1C-0104 — Page-20 closure-composed causal rollover

- **Recorded/published:** `2026-07-21T05:33:54+02:00`.
- **Protocol:** zero-call ingest all 266 O1C-0103 occurrence rows as a 265-clause
  lineage-32 native chunk; retain the inherited five-clause proof namespace and
  new 84-clause fixed-point proof namespace separately; compose the then-fresh Page 20 /
  lineage 33 at active limit 247. No intent or science authorization.
- **Native attic:** 21 chunks / 2,603 unique clauses / 7,358,158 literals /
  29,443,235 B, with 2,613 occurrences / ten duplicates / 14 native relations /
  2,592 native undominated. New chunk is `f97ec1c7…`, 3,024,419 B.
- **Logical registry:** append-only chronology preserves the prior 2,343 prefix:
  old native 2,338 → old derived 5 → new native 265 → new derived 84. Combined
  registry is 2,692 clauses / 7,611,885 literals / 30,458,499 B, inventory
  `9b61b7e9…`, vault `ed53e022…`, 119 relations and 2,579 undominated.
- **Page/state:** Page 20 is 192 native + 3 inherited-derived + 52 new-derived =
  247 clauses / 690,319 literals / 2,762,455 B, SHA `537f63c5…`. It leaves 265
  clause slots, 909,681 literal slots and 5,626,153 payload bytes. The composed
  Page is the authoritative returned state; its pure-native selector base
  `1b46e9d8…` remains separately replayable and unactivated.
- **Proof namespaces:** inherited closure/overlay remain 5/3. New closure is 84
  clauses / 957,359 B, SHA `f351b4d6…`; new overlay is 52 clauses / 591,407 B,
  SHA `44175f53…`. Derived occurrence count remains zero.
- **Classification:** `PAGE20_CLOSURE_COMPOSED_CAUSAL_ROLLOVER_PREPARED`.
  Lossless public representation/state only; no new native science clause,
  recovered key/model/posterior, action crossing or attacker-valid entropy/
  domain reduction.
- **Validation/resources:** 18 focused tests, Ruff clean, Pyright zero. Canonical
  atomic bundle is 16 files / 9,605,074 B; all 15 listed artifact hashes verify.
  Zero native preflight/solver/science/target/truth/reveal/refit calls. Page 20
  and lineage 33 were fresh and unburned at publication; O1C-0105 has since
  burned both exactly once.
- **Hypothesis/next:** H104 preparation achieved, but its live outcome is now
  operationally terminal and scientifically inconclusive under O1C-0105. The
  active successor is H106's typed Page-21 vault; Page 20 must never be replayed.
- **Artifacts:** [interpretation](O1C0104_PAGE20_CAUSAL_ROLLOVER_INTERPRETATION_20260721.md);
  [manifest](o1c104_page20_causal_rollover_seed_20260721/causal-rollover-preparation-manifest.json),
  9,830 B / SHA `2e784eea…`.

## O1C-0105 — Page-20 clause-type boundary

- **Time:** intent `2026-07-21T06:10:02.933000+02:00`; result recorded
  `2026-07-21T06:10:18.171226+02:00`.
- **Protocol:** consume the sole authorized Page-20 / lineage-33 continuation
  after the focused gate and zero-call preflight. Persist intent before the
  irreversible call; bind all 2,692 registry identities, bank `c0db45c1…`,
  receipt `f025fffa…` and both derived proof namespaces.
- **Outcome:** `PARENT_CENTERED_CONTINUATION_OPERATIONAL_TERMINAL`,
  `science_gain=false`. Adapter validation rejects the active vault before
  command construction and before any native process launch because the legacy
  grouped no-good certifier does not accept all derived residents. The one
  intent/call and all 128 requested conflicts are conservatively consumed;
  actual/billed are `null`, command/return code/stdout/stderr are absent, and
  wall time is `15.273985124978935 s`.
- **Exact offline census:** 192/192 emitted clauses, 3/3 inherited derived
  clauses and 41/52 new derived clauses independently pass the standalone
  grouped score bound. The eleven failing new-closure indices
  `1,3,4,5,6,7,8,9,10,11,14` are all valid Generation-1 resolvents over pivot
  223, but pivot elimination does not preserve the narrower standalone
  score-no-good certificate. They are logical proof consequences, not admissible
  rows for the legacy flat active-vault channel.
- **State/breadcrumb:** Page 20 / lineage 33 are permanently burned; never retry
  or replay them. No clause, model, key, posterior, solver trace or search result
  was produced, so this is not a cryptanalytic negative. No evidence is lost:
  registry 2,692, bank `c0db45c1…` and receipt `f025fffa…` remain exact, and all
  eleven resolution-valid clauses remain in immutable proof sidecars.
- **Hypothesis/next:** H104 is operationally terminal/inconclusive. O1C-0106
  has since atomically sealed H106's fresh Page 21 / lineage 34 typed active
  vault as 203 emitted + 3 inherited-derived + 41 new-derived clauses, while all
  eleven non-standalone resolvents remain sidecar-only. O1C-0107 now owns the
  exact integration, one zero-call preflight and at most one lineage-34 call.
- **Artifacts:** raw [result](O1C0105_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260721.json),
  SHA `f4e4e2ef4fcec6817b3fa6cf445448cae9aa693460c14cd2a8f7a7a3a295d66b`;
  [interpretation](O1C0105_PAGE20_TYPE_BOUNDARY_INTERPRETATION_20260721.md);
  [capsule](../runs/20260721_060959_396348_O1C-0105_apple8-parent-centered-continuation-v1/RUN.md),
  manifest SHA `5185f293b51a1185cca1d06f18f6c4ca85172bd1245bb08867df293a995f8d97`;
  intent SHA `013ad6009c770b1370a935584ccd0f85acbc737b4895ab3ee09c6e6d58a558f9`.

## O1C-0106 — Page-21 type-safe causal rollover

- **Recorded/published:** `2026-07-21T07:51:10+02:00`.
- **Protocol:** reconstruct O1C-0105's unchanged certified parent state, preserve
  native evidence and both resolution-proof namespaces byte-exactly, exclude
  only the eleven non-standalone O1C-0104 resolvents from ACTIVE, and publish a
  fresh Page 21 / lineage 34 only after the real v8/native-equivalent certifier
  accepts every serialized active row. No intent or science authorization.
- **Outcome:** atomic 17-file / 9,922,023-byte bundle at commit `376fa11`;
  source/test preparation commit `59273ab`. Manifest SHA-256 is
  `91044c235473c1a24fdeeb283454babc5ebc800ea19236840dd7193d6f3c96c2`.
  Page 21 is fresh and unburned.
- **Page/state:** 203 emitted + 3 inherited-derived + 41 new-derived = 247
  active clauses / 690,330 literals / 2,762,499 B, SHA
  `36091952f38fbe5b73e20311083c7e1bfc30271cfcd6dba2f46f73f051f65fa8`.
  Headroom is 265 clauses / 909,670 literals / 5,626,109 B. The append-only
  logical registry stays 2,692 clauses / 7,611,885 literals / 30,458,499 B;
  bank `c0db45c1…` and receipt `f025fffa…` remain unchanged.
- **Type/certification:** all 247 ACTIVE clauses pass the exact v8 theorem;
  maximum UB is `14.605986705470585 < tau=14.606178797892962`, strict margin
  `0.00019209242237749891`. Audit SHA is
  `cec84918ddaba8d0c8d8b6513a8a681c1108a088089ba2534d27d7b37e2f1125`.
  The exact eleven closure indices `1,3,4,5,6,7,8,9,10,11,14` are excluded from
  ACTIVE only and remain in both immutable sidecars and the logical registry.
  Residency SHA is `b55e8cb25a84c64883bd5a90ff620f5c4e3bfb62960ae97ca2dfc4eef9987f75`;
  activation-ledger SHA is
  `cd74577f064a70f8725a0e11c1ced134814e2735e594945d8bdfb01827f5230a`.
- **Authorization/claim boundary:** zero native preflight, solver, science,
  target-byte, truth-key, reveal or refit calls. This is a typed-memory and
  bounded-state preparation result, not a native-clause, key, model, posterior
  or attacker-valid entropy/domain result. Page 20 remains burned forever.
- **Validation/resources:** 20 tests passed in `633.39 s`, max RSS
  `866,238,464 B`, zero swaps. Atomic publication took `664.25 s`, max RSS
  `914,685,952 B`, zero swaps. These costs regenerate and seal provenance; they
  are not cryptanalytic compute or evidence.
- **Hypothesis/next:** H106 remains active for the still-unmeasured live
  consequence. O1C-0107 binds the exact manifest/Page/residency/activation/audit
  seals, runs one focused serialized gate and one zero-call preflight, then
  consumes fresh lineage 34 exactly once. Never replay O1C-0105 or Page 20.
- **Artifacts:** [result](O1C0106_PAGE21_TYPE_SAFE_ROLLOVER_RESULT_20260721.md);
  [manifest](o1c106_page21_type_safe_rollover_seed_20260721/causal-rollover-preparation-manifest.json);
  [audit](o1c106_page21_type_safe_rollover_seed_20260721/page-21-v8-certification-audit.json).

## O1C-0107 — Page-21 typed parent-centered continuation

- **Time:** `2026-07-21T08:25:52.715764+02:00` to
  `2026-07-21T08:26:32.563783+02:00`.
- **Protocol:** bind the exact O1C-0106 17-file bundle, reproduce its 247/247
  v8 certification before intent, consume fresh Page 21 / lineage 34 exactly
  once and persist every native/adapter/capsule artifact before interpretation.
- **Outcome:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN` at
  requested/actual/billed `128/57/57`. The native sieve emits 266 distinct
  globally novel clauses / 752,466 literals against the full 2,692-identity
  registry. Native wall is 0.781913 s, peak RSS 372,506,624 B. Page 21 is burned
  permanently.
- **Live state:** 255 confirmed one-shot actions make 33,380 probes and zero
  certified crossings. The 24,576-byte bank evolves
  `c0db45c1…→62360d82…`; 255/256 coordinate records change and variable 241
  remains empty. Receipt SHA is `a3578ea3…`.
- **Exact closure:** 153 single-pivot native/native pairs, all pivot 32, produce
  153 distinct globally novel G1 resolvents / 437,591 literals; Generation 2 is
  empty. 119 resolvents strictly subsume 166 native clauses. Real v8
  certification passes 149/153 and excludes indices `1,2,32,55` from ACTIVE
  only.
- **Claim boundary:** real Full-256 no-good and exact proof-closure gain; no
  recovered key/model/posterior/beam, certified action crossing or attacker-valid
  entropy/domain reduction.
- **Next:** O1C-0108 zero-call appends all 266 native clauses, retains all 153
  proof identities, composes fresh Page 22 / lineage 35 at active limit 246 and
  carries only bank `62360d82…` / receipt `a3578ea3…`. Never replay Page 21.
- **Artifacts:** raw [result](O1C0107_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260721.json),
  SHA `3d16db8a…`; [interpretation](O1C0107_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260721.md);
  [capsule](../runs/20260721_082548_917617_O1C-0107_apple8-parent-centered-continuation-v1/RUN.md),
  manifest SHA `ffafafaa…`.

## O1C-0108 — Page-22 type-safe causal rollover

- **Published:** `2026-07-21T09:34:45+02:00`.
- **Protocol:** append all 266 sealed O1C-0107 native clauses, independently
  rederive the exact 153-clause pivot-32 fixed point, retain all proof identities,
  v8-classify every candidate and publish only a fully certified fresh page.
- **Outcome:** `PAGE22_TYPE_SAFE_CAUSAL_ROLLOVER_PREPARED`, zero calls. Native
  attic becomes 22 chunks / 2,869 unique / 2,879 occurrences; logical registry
  becomes 3,111 identities. Page `18387804…` is 53 emitted + 3 D0 + 41 D1 +149
  D2 =246 clauses with exact 266-clause headroom.
- **Type boundary:** 149/153 new resolvents pass; indices `1,2,32,55` remain
  sidecar-only. All 246 ACTIVE rows pass. No evidence is discarded or relabeled.
- **Validation/resources:** 24/24 focused tests, Ruff clean, Pyright zero,
  independent review no P0--P2. Publication 231.73 s, peak RSS 723,533,824 B,
  zero swaps. 20-file bundle, manifest `f16d505f…`, 19/19 artifacts verify.
- **Claim/next:** bounded typed-memory preparation, not a key/posterior/entropy
  result. O1C-0109 binds only exact Page 22 and may consume lineage 35 once,
  with a tiny bounded local-prunable breadcrumb sidecar. Never replay Page 21.
- **Artifacts:** [result](O1C0108_PAGE22_TYPE_SAFE_CAUSAL_ROLLOVER_RESULT_20260721.md);
  [manifest](o1c108_page22_type_safe_causal_rollover_seed_20260721/causal-rollover-preparation-manifest.json);
  [audit](o1c108_page22_type_safe_causal_rollover_seed_20260721/page-22-v8-certification-audit.json).

## O1C-0109 — Page-22 bounded-breadcrumb continuation

- **Time:** `2026-07-21T10:34:13+02:00` to
  `2026-07-21T10:34:58.616343+02:00`.
- **Protocol:** bind and re-certify the exact 20-file O1C-0108 bundle, add one
  fixed 256-row local-prunable sidecar before crossing mutation without changing
  action order, consume Page 22 / lineage 35 once, and compare every emitted
  identity against the complete 3,111-clause logical registry.
- **Outcome:** `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN` at
  requested/actual/billed `128/34/34`. All 267 emitted clauses are distinct and
  globally novel; 749,811 literals, aggregate `228da2ac…`. All witness UBs are
  strict below tau and Page 22 is burned permanently.
- **Runtime/state:** native wall 0.716391 s, peak RSS 371,752,960 B; 255 actions,
  33,569 probes and zero direct certified crossings. Bank grows
  `62360d82…→efffdc20…` by exactly the probe count; 255/256 records change.
- **Hidden field:** 100/100 bounded rows survive with zero overflow: 37 ONE and
  63 BOTH, all after coordinate consumption. They collapse to only coordinates
  193 and 196 over 57 parents. The pre-truth ONE sums are negative at both, so
  the frozen relative reader predicts bit 0 twice; no truth was read by O1C-0109.
- **Next:** O1C-0110 appends the harvest and composes Page 23 with zero calls.
  O1C-0111 separately checks the two frozen directions against the sealed
  historical reveal. Never retry Page 22 or reinterpret 100 events as 100 bits.
- **Artifacts:** raw [result](O1C0109_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260721.json),
  SHA `22ec1c6a…`; [interpretation](O1C0109_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260721.md);
  [capsule](../runs/20260721_103413_313078_O1C-0109_apple8-parent-centered-continuation-v1/RUN.md),
  inventory SHA `050a073b…`.

## O1C-0111 — frozen two-coordinate breadcrumb alignment

- **Time:** 2026-07-21 11:31 CEST, jointly evaluated with O1C-0112.
- **Protocol:** authenticate and fsync the exact pre-truth ONE/BOTH score freeze,
  then consume one cached broker-verified historical truth object without any
  solver, fresh target, update or refit.
- **Outcome:** `RETROSPECTIVE_TWO_COORDINATE_MIXED_OR_WRONG`. Primary and
  secondary are each `0/2`: both predicted coordinates 193 and 196 as bit 0;
  both historical bits are 1. Identity loses to global sign flip and ranks
  `256/256` under the frozen cyclic control.
- **Decision:** close direct local-prunable sign orientation. Preserve event
  identity/coverage as a causal-selection breadcrumb; never invert post reveal.
- **Artifacts:** [result](O1C0111_BREADCRUMB_SIGN_ALIGNMENT_RESULT_20260721.json),
  [interpretation](O1C0111_BREADCRUMB_SIGN_ALIGNMENT_INTERPRETATION_20260721.md),
  [design](O1C0111_BREADCRUMB_SIGN_ALIGNMENT_DESIGN_20260721.md), and joint
  [capsule](../runs/20260721_113111_793173_O1C-0111_O1C-0112_joint-refrozen-historical-alignment-v1/RUN.md).

## O1C-0112 — frozen 255-coordinate bank alignment

- **Time:** 2026-07-21 11:31 CEST, jointly evaluated with O1C-0111.
- **Protocol:** authenticate prior/final 24,576-byte banks, freeze one primary
  and six diagnostic formulas before truth, fsync the envelope, then evaluate
  against the same cached verified historical object.
- **Outcome:** `RETROSPECTIVE_FULL_BANK_NO_DIRECTIONAL_ALIGNMENT`. Primary is
  `130/255`, tail `0.401134`, cyclic rank `198/256`, negative sign-flip margin,
  zero exact bytes and zero exact 16-bit words. Best secondary raw count is
  `138/255`, tail `0.105161`, rank `166/256`, also negative margin. No gate passes.
- **Operational note:** the preceding capsule rejected the noncanonical raw JSON
  after one file read but before broker verification/key extraction. Commit
  `f2477af` removed only that extra formatting condition, added a regression test,
  and refroze all score formulas before the successful read.
- **Decision:** retain the bank as bounded causal/query-priority memory; close
  unconditional marginal sign as a key posterior and pivot to a cross-target
  learned, output-conditioned relational operator.
- **Artifacts:** [result](O1C0112_FULL_BANK_SIGN_ALIGNMENT_RESULT_20260721.json),
  [interpretation](O1C0112_FULL_BANK_SIGN_ALIGNMENT_INTERPRETATION_20260721.md),
  [design](O1C0112_FULL_BANK_SIGN_ALIGNMENT_DESIGN_20260721.md), terminal
  [contract capsule](../runs/20260721_112152_890375_O1C-0111_O1C-0112_joint-frozen-historical-alignment-v1/RUN.md),
  and successful [capsule](../runs/20260721_113111_793173_O1C-0111_O1C-0112_joint-refrozen-historical-alignment-v1/RUN.md).

## O1C-0110 — Page-23 type-safe causal rollover

- **Published:** 2026-07-21 after the O1C-0111/O1C-0112 diagnostic completed;
  the operation itself is zero-call and independent of their truth result.
- **Outcome:** `PAGE23_TYPE_SAFE_CAUSAL_ROLLOVER_PREPARED`. All 267 O1C-0109
  native clauses are appended; exact pivot-194 closure adds 48 new clauses and
  reaches fixed point in Generation 2. Attic is 23 chunks / 3,136 unique / 3,146
  occurrences; logical registry is 3,426.
- **Page:** 4 emitted + 3/41/149 inherited derived + 48 new derived = 245 active
  clauses. All 245 pass v8; maximum new UB `14.561642594796334 < tau`. Page
  SHA is `023c1565…` and exact clause headroom is 267.
- **Publication/validation:** atomic no-replace 23-file bundle, manifest
  `f1b9bd7f…`; 18/18 focused tests plus Ruff/Pyright/PyCompile/diff check green.
- **Boundary/next:** zero solver/native/reveal/truth/refit calls; Page 23 is fresh
  and unburned. This preserves the fourth continuation opportunity but adds no
  key/posterior/entropy result. Freeze the next operator before consuming it.
- **Artifact:** [result](O1C0110_PAGE23_TYPE_SAFE_CAUSAL_ROLLOVER_RESULT_20260721.md)
  and [manifest](o1c110_page23_type_safe_causal_rollover_seed_20260721/causal-rollover-preparation-manifest.json).

## O1C-0113 — lineage-factorized forbidden-state maximin rank

- **Time:** 2026-07-21 13:00:47 CEST; 29.924596 s in-capsule wall.
- **Source freeze:** commit `04aa684`; exact 4,096 O1C-0057 decoys, eight-block
  publication, 3,426 Page-23 logical identities and 23 chronological lineages.
- **Protocol:** evaluate one union 3,971-variable forward scope for all candidates,
  freeze primary/key-rotated/block-rotated `23x4096` raw matrices and six
  Rank-PoE prefixes, then insert the broker-verified historical truth once under
  symmetric 4,097-candidate midranks. No solver, Page, fresh target, refit, GPU or
  MPS call.
- **Outcome:** `RETROSPECTIVE_LINEAGE_MAXIMIN_NO_ALIGNMENT`. Frozen primary ranks
  `4097/4097` at P1/P2/P23 and `4007/4097` at P4/P8; key-literal rotation also
  ranks `4097/4097` at P23, block rotation ranks `2264/4097`. Both promotion
  gates fail; O1C-0057 score-order correlation is `-0.0249672`.
- **Boundary breadcrumb:** a post-result lower-is-better diagnostic ranks primary
  `1/4097` at every prefix and block rotation `2451/4097`, but key rotation also
  ranks 1. This cannot rescue the frozen result. It identifies target-boundary
  proximity in aligned internal trajectories and authorizes one consumed-target
  local-direction diagnostic, not a sign sweep or recovery claim.
- **Lifecycle note:** one pre-freeze metadata-only reveal-file access exposed field
  names but zero key material; it is recorded explicitly. The formal process still
  fsynced every score artifact before its sole truth-bearing read.
- **Resources:** 681,492,480 B peak RSS, 29.800686 CPU s; limits pass. Page 23
  remains unburned.
- **Artifacts:** [result](O1C0113_LINEAGE_MAXIMIN_RANK_RESULT_20260721.json),
  [interpretation](O1C0113_LINEAGE_MAXIMIN_RANK_INTERPRETATION_20260721.md),
  [design](O1C0113_LINEAGE_MAXIMIN_RANK_DESIGN_20260721.md), and
  [capsule](../runs/20260721_130047_884979_O1C-0113_lineage-maximin-rank-v1/RUN.md),
  manifest SHA `471c5e36…`.

## O1C-0114 — BUILD-frozen parent-criticality local reader

- **Time:** 2026-07-21 13:54:29 CEST; 0.041255 s in-capsule wall.
- **Source freeze:** commit `afafde7`; primary state 17 f64 / 136 B / SHA
  `27121a6e…`, matched raw-sign control 16 B / SHA `c592173e…`.
- **BUILD selection:** fixed target-LOO grid selects local `lambda=0.1` at
  `294/491` active and NLL `0.685181238`, versus raw sign `lambda=0.001`,
  `273/491`, NLL `0.687921727`. No DEVELOPMENT value selected any parameter.
- **Protocol:** persist both states and six complete target/control prediction
  vectors before one 64-byte semantic label read. Two fields contain 1,287 and
  925 public-only factors; 151/130 coordinates are active. Zero target refits,
  solver, Page, fresh-target, GPU or MPS calls.
- **Outcome:** `CONSUMED_DEVELOPMENT_LOCAL_READER_NO_TRANSFER`. Primary is
  `75/151` and `60/130`, pooled `135/281=48.04%`, NLL `0.697488123`,
  `-3.206` compression bits. Raw sign is `151/281` but NLL `0.700423104`.
  Fixed +1 rotation is `155/281`, NLL `0.688047077`; a BUILD-only shift audit
  leaves shift 0 uniquely best and rejects a portable off-by-one mechanism.
- **Lifecycle/resources:** prediction-freeze SHA `f282aba1…`; one earlier
  metadata/hash-only pathname access exposed zero label bits, zero semantic
  reads before freeze, one afterward. 42,205,184 B peak RSS; Page 23 unburned.
- **Artifacts:** [result](O1C0114_PARENT_CRITICALITY_LOCAL_READER_RESULT_20260721.json),
  [interpretation](O1C0114_PARENT_CRITICALITY_LOCAL_READER_INTERPRETATION_20260721.md),
  [design](O1C0114_PARENT_CRITICALITY_LOCAL_READER_DESIGN_20260721.md), and
  [capsule](../runs/20260721_135429_600274_O1C-0114_parent-criticality-local-reader-v1/RUN.md),
  manifest SHA `23abd88c…`.

## O1C-0115 — inverse-boundary local-direction landscape

- **Time:** 2026-07-21 14:07:43 CEST; 60.625357 s in-capsule wall.
- **Panel:** eight deterministic SHA-ranked masks at each radius
  `8/16/32/64/128`, every 256 one-bit neighbor, 40 bases and
  `10,280/10,280` distinct candidates. Mask manifest `884cbdff…`; union scope
  3,970 variables.
- **Protocol:** separately insert every candidate into the sealed 4,096-decoy
  lineage distributions, compound ascending midrank quantiles over all 23
  slots, and compare injected-wrong versus already-correct bit deltas. Primary
  and block rotation use matched work; no solver, Page or fresh target.
- **Outcome:** `RETROSPECTIVE_BOUNDARY_NO_LOCAL_DIRECTION`. Primary per-radius
  AUC is `0.513506/0.513273/0.488835/0.503034/0.490290`; every clustered 95%
  interval contains half. Mean within-base AUC `0.498176`, stratified interval
  `[0.482091,0.513796]`; block control `0.503007`. Two bases have no helpful
  correcting move, while zero are strict all-neighbor local minima. Distance
  correlations are null/wrong-signed.
- **Decision:** retain the exact truth basin as a supplied-candidate verifier,
  close scalar/prefix/radius/mask repair sweeps, and replace collapse with a
  BUILD-only chronological-lineage/active-min-witness response reader.
- **Resources/artifacts:** 796,131,328 B peak RSS, no swaps/GPU/MPS; Page 23
  unburned. [Result](O1C0115_BOUNDARY_LANDSCAPE_RESULT_20260721.json),
  [interpretation](O1C0115_BOUNDARY_LANDSCAPE_INTERPRETATION_20260721.md),
  [design](O1C0115_BOUNDARY_LANDSCAPE_DESIGN_20260721.md), and
  [capsule](../runs/20260721_140743_018226_O1C-0115_boundary-landscape-v1/RUN.md),
  manifest SHA `f6d71a4f…`.

## O1C-0116 — HAMIR active-witness identity residual

- **Time:** 2026-07-21 15:25:58–15:26:14 CEST; 16.481279 s wall.
- **Source freeze:** commit `6c3015c`; config SHA `d7f619b5…`; result SHA
  `9c9715f5…`. Twelve focused tests pass, Ruff is clean and Pyright reports zero
  errors before the formal run.
- **Protocol:** on four public BUILD targets, compute exact bit-0/bit-1 candidate
  forward assignments for the active H16 minimum witness. Bind role/sign family,
  unordered witness identity and intervention amplitude into four complex
  channels at poles `0.5/0.875`; fit only a nested target-OOF additive residual
  over frozen O1C-0114. Primary, identity-erased, target-salted and key-rotated
  arms use matched work. Features, carriers, inner OOF and source seals precede
  all corresponding label-dependent selection.
- **Outcome:** `BUILD_NULL_IDENTITY_PRESERVED`. Primary stays `294/491` active
  but NLL worsens `0.685181238→0.685724484`; alphas are `0,0,0.86,0` and the
  nonzero fold also worsens. Controls reach `289/491`, `290/491`, `291/491` and
  all gain/control gates fail. Branch swap remains exact negation (`0.0` error).
- **State/resources:** label-free carrier `16,673` B, HAMIR component `16,801`
  B, composed deployment `16,937` B; 36,864 candidate forward evaluations;
  133,758,976 B peak RSS. Zero solver/Page/DEVELOPMENT/fresh/sibling/GPU/MPS.
- **Decision:** close retained Counter-aggregated H16 HAMIR without a resweep.
  Preserve O1C-0114 and move O1C-0117 before Counter aggregation to test raw RUP
  chronology against count-preserving order destruction. Page 23 stays fresh.
- **Artifacts:** [result](O1C0116_HAMIR_RESPONSE_RESULT_20260721.json),
  [interpretation](O1C0116_HAMIR_RESPONSE_INTERPRETATION_20260721.md),
  [design](O1C0116_HAMIR_RESPONSE_DESIGN_20260721.md), and
  [capsule](../runs/20260721_132558_148790_O1C-0116_hamir-response-v1/RUN.md).

## O1C-0119 — exact Full256 assumption-core export

- **Time:** 2026-07-22 01:27:24–01:27:33 CEST; `8.571290458 s` wall.
- **Source freeze:** commit `f7a6f0c`; runner SHA `012e21ab…`; native adapter
  SHA `60180481…`; immutable result SHA `98242739…`; attacker-freeze SHA
  `19212c6d…`.
- **Protocol:** stream 16 O1C-0057 top candidates, 16 deterministic one-bit
  contrasts around top-1 and 16 panel controls as complete-key assumptions
  through one persistent CaDiCaL process on C8 and one on exact A518B-K4,4.
  Negate every failed assumption core and apply only same-arm one-pivot binary
  resolution before opening the historical reveal.
- **Outcome:** `EXACT_STRUCTURED_KEY_DOMAIN_CORE_EXPORT`. Both arms return
  `48/48` direct cores and the same 48 width-255 clauses. The contrast star
  yields 32 arm-qualified / 16 globally distinct width-254 resolvents. The
  combined exact population is 64 clauses with a 47-clause subsumption
  antichain; each narrowest clause excludes exactly four keys.
- **Structure:** every direct core omits variable 256. Every resolvent omits
  variable 256 plus its one-bit pivot; C8 and K4,4 have complete direct and
  derived overlap, so no representation differential is claimed.
- **Verification/resources:** target satisfies all 64 clauses and is SAT in both
  formulas; zero recovered bits/keys. Process peak `95,731,712 B`; no Page,
  fresh-target, sibling, GPU or MPS work.
- **Decision:** H122 is supported. Immediately feed the exact core back as a
  smaller partial assumption set and recursively distill it; do not add another
  passive representation layer first.
- **Artifacts:** [result](SCRATCH_FULL256_K44_ASSUMPTION_CORE_RESULT_20260722.json)
  and [capsule](../runs/20260722_012724_O1C-0119_full256-k44-assumption-core-v1/RUN.md).

## O1C-0120 — recursive Full256 core reaches width 246

- **Time:** 2026-07-22 02:27–03:27 CEST; 3,600-second parent horizon.
- **Source/result:** runner `34a80818…`, native `3cbe8e51…`, formula
  `7ee69899…`; immutable partial transcript SHA `1cacd7fb…` and checkpoint
  result `research/O1C0120_WIDTH246_CHECKPOINT_RESULT_20260722.json`.
- **Outcome:** `EXACT_RECURSIVE_KEY_CORE_CHECKPOINT`. One accepted size-8
  deletion frees variables `1..8` in addition to 143/256. The exact key-only
  core shrinks `254→246`, is immediately re-fed at status 20, and excludes
  `2^10=1,024` complete keys instead of four: a 256-fold exact-domain gain.
- **Work:** 76 retained query rows, 301,428 conflicts, 1,173,896 decisions,
  20,491,325,749 propagations and 670,285,824 B peak RSS. Zero recovered
  bits/keys and no target reveal/Page.
- **Operational boundary:** the obsolete parent watchdog killed the still-live
  size-4 search. All preceding exact rows remain valid. Never replay this with
  another wall timeout; continue from width 246 with live fsync checkpoints.
- **Decision:** H123 supported. Start the no-timeout width-246 continuation and
  feed exact transitions into O1's living provenance state.
- **Capsule:** [run](../runs/20260722_032722_O1C-0120_recursive-core-width246-checkpoint-v1/RUN.md).

## O1C-0131 — exact core geometry transfers across four contrast centers

- **Time:** 2026-07-22 04:04:05–04:45:13 CEST; four persistent no-timeout
  CaDiCaL arms remain live after the milestone.
- **Protocol:** flip center coordinates `34/110/159/244` independently, begin
  from exact width-255 cores on the unchanged A518B-K4,4 formula, recursively
  accept only status-20 failed subsets, then resolve each exact contrast core
  with the sealed O1C-0120 center on exactly one complementary pivot.
- **Outcome:** `EXACT_CONTRAST_CORE_TRANSFER`. All four arms accept the same
  first-byte deletion at query 31 and reach width 247 with free variables
  `1..8,256`; all four immediate re-feeds return status 20. Resolution yields
  four distinct width-246 clauses. Exact enumeration proves their union with
  the center excludes 3,072 complete keys, 3× the prior center and 768× the
  original four-key subcube.
- **Resources at acceptance:** 496,894 summed conflicts, 2,494,066 decisions,
  28,346,694,316 propagations; 475,348,992 B maximum per-arm peak RSS and
  1,825,275,904 B summed arm peaks. No reveal, Page, recovered bit or key.
- **Decision:** H124 supported. Complete the `34×110` double-flip corner with
  the live-adaptive O1C-0132 scheduler; a matching width-247 core closes the
  exact square and enables a width-245 two-pivot resolvent.
- **Artifacts:** [result](O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json)
  and [capsule](../runs/20260722_044513_O1C-0131_contrast-core-transfer-v1/RUN.md).

## O1C-0136 — exact two-pivot contrast square reaches M245

- **Milestone time:** 2026-07-22 05:16:42–05:23:26 CEST; the live adaptive arm
  remains running and was not stopped or signaled for this receipt.
- **Protocol:** start the `34×110` double-flip candidate directly from the
  sealed common M247 mask on unchanged A518B-K4,4. Accept only the native q0
  status-20 failed-assumption clause, bind it to C11 by raw row SHA, then resolve
  `C00/C10/C01/C11` independently in both pivot orders. Enumerate the complete
  14-coordinate union against the sealed O1C-0131 clauses.
- **Outcome:** `EXACT_TWO_PIVOT_CONTRAST_SQUARE_M245`. q0 returns exact status
  20 on M247 in 1,385 conflicts / 36.542522 s; row SHA `7c5ff4d1…`. Both paths
  yield byte-identical M245 SHA `701ae0ac…`, freeing `1..8,34,110,256` and
  excluding 2,048 keys. Enumeration proves overlap 1,536, incremental +512 and
  combined union 3,584 keys: 896× O1C-0119.
- **Boundary:** zero reveal/Page/recovered bits/recovered keys. The q0 prefix and
  first DERIVED row are sealed; the active LIVE/CHECKPOINT were not modified or
  whole-file sealed. This is exact domain pruning, not recovery.
- **Architecture breadcrumb:** current O1C-0128 does not register the
  live-adaptive O1C-0136 header/source; q0 frees no coordinate and the derived
  square/domain gain is never ingested. Next version a generic stream registry
  plus bounded contrast/operator receipt state without restarting the live
  lineage.
- **Artifacts:** [result](O1C0136_EXACT_CONTRAST_SQUARE_MILESTONE_RESULT_20260722.json),
  [verifier](../scratch/o1c0136_adaptive_contrast_square/verify_exact_union.py)
  and [capsule](../runs/20260722_052326_O1C-0136_exact-contrast-square-m245-v1/RUN.md).

### O1C-0136 post-milestone selector handoff

- **Temporal correction:** the architecture breadcrumb above records the state
  at milestone seal. Immediately afterward, selector source SHA `cc6016fc…`
  deployed the generic source registry with registry SHA `d16cf11d…`.
- **Contemporaneous handoff observation:** the session recorded old selector
  PID 13495 exiting 0, PID 44201 resuming from checkpoint generation 396 / 632
  stream rows, and the then-present 18 O1C-0136 lines emitting generation 397.
  No separate immutable transition receipt was emitted, so these operational
  details are not treated as independently reconstructed scientific evidence.
- **Durable live receipt:** the process record names PID 44201, the current
  checkpoint contains the O1C-0136 source cursor, and native q18 independently
  records generation 398 with scheduler status `updated` and order SHA
  `4fae809a…`; its raw row SHA is `b7c29c33…`. Thus raw O1C-0136 LIVE ingestion
  is closed and the source cursor remains live.
- **Remaining H126 gap:** O1C-0136 DERIVED C11/resolution/union semantics and
  the exact M245 / incremental +512 domain-gain reward are not yet represented
  in bounded contrast/operator state. That is the next architecture test; the
  immutable milestone result and capsule remain historical and unchanged.
- **Handoff artifact:** [O1C-0139 result](O1C0139_LIVE_SOURCE_REGISTRY_HANDOFF_RESULT_20260722.json),
  SHA `0804fdb4…`, and [capsule](../runs/20260722_052919_O1C-0139_live-source-registry-handoff-v1/RUN.md).

## O1C-0140 — bounded exact operator router selects P110×P244

- **Outcome:** `GO_BOUNDED_EXACT_OPERATOR_ROUTER`. A 10,296-B
  stream-length-independent state consumed sealed exact receipts, made zero
  solver calls and selected `P110×P244`; exhaustive conditional accounting was
  old union 3,584, overlap 1,536, marginal +512, projected union 4,096.
- **Boundary/next:** this was a preflight, not a gain. Its one-query successor
  became O1C-0142. [Preflight](O1C0140_EXACT_OPERATOR_ROUTER_PREFLIGHT_20260722.json),
  SHA `1ec18ada…`.

## O1C-0141 — MPS anchor-transfer correction and live warm handoff

- **Correction:** O1C-0137's post-transfer observations are invalid: temporary
  CPU anchor tensors used non-blocking MPS transfers and could outlive their
  backing storage. The repaired path verifies authoritative labels on CPU and
  uses a bounded synchronous transfer.
- **Outcome:** clean O1C-0134 step-660 model/optimizer state loaded exactly;
  anchor checks and all 34 shared-core gradients pass, and the durable step-700
  checkpoint was sealed. The corrected continual learner remains live through
  its natural schedule point. This is validation, with 0 recovered bits/keys.
- **Artifacts:** [fix](O1C0141_MPS_ANCHOR_TRANSFER_FIX_RESULT_20260722.json),
  [handoff](O1C0141_FIXED_WARM_HANDOFF_RESULT_20260722.json), and
  [capsule](../runs/20260722_055720_O1C-0141-HANDOFF_fixed-warm-handoff-step700/RUN.md).

## O1C-0142 — exact P110×P244 face adds 512 keys

- **Outcome:** `EXACT_P110_P244_TWO_PIVOT_M245_GAIN`. The actual full-round q0
  took `47.549142 s`, returned status 20 and M247, and both exact composition
  paths converged on M245 with free variables `1..8,110,244,256`.
- **Exact accounting:** old union 3,584; new subcube 2,048; overlap 1,536;
  marginal +512; combined union 4,096. Recovered bits/keys are `0/0`.
- **Feedback/boundary:** raw q0 was reingested by the live selector at generation
  616. H126 remains active while O1C-0143 builds semantic state conditioning and
  emits the one-query O1C-0144 action.
- **Artifacts:** [result](O1C0142_P110_P244_EXACT_GAIN_RESULT_20260722.json), SHA
  `406fb8c6a755987c9e03a1ff2e9caa00899849bda1649b044d7d8860b381bcd3`,
  and [17/17 capsule](../runs/20260722_062550_O1C-0142_exact-p110-p244-m245-gain-v1/RUN.md),
  manifest SHA `e5d5d156f83be4ebf7edbce9c71af5ed2dfae1a03b27993235c1b4b22d5f4fd2`.

## O1C-0143 — semantic receipt changes the bounded next action

- **Outcome:** `GO_CONTINUAL_EXACT_OPERATOR_ROUTER`. At commit `2795694`, the
  same 10,296-B state ingested O1C-0142's exact +512 receipt once, advanced
  `update 6→7`, reproduced the 4,096-key attic and selected
  `COMPLETE_SQUARE_P034_P244` at probability `0.424921` versus `0.244427` next.
  Zero solver calls or recovery claims were made.
- **Artifact:** [preflight](O1C0143_CONTINUAL_EXACT_ROUTER_PREFLIGHT_20260722.json),
  SHA `079651ca5c0917370af9f3a477070da554991dec6faa1de6b209269aee9f5ed0`.

## O1C-0144 — selected P034×P244 face adds 512 keys

- **Outcome:** `EXACT_P034_P244_TWO_PIVOT_M245_GAIN`. The sole q0 returned
  status 20 / exact M247 in `45.971402 s` (`46.406 s` including load), peak RSS
  `319,963,136 B`, direct SHA `36e372d7…`; q1 never started. Both resolution
  paths yield M245 SHA `419c83f7…`, freeing `1..8,34,244,256`.
- **Exact accounting:** prior union 4,096; overlap 1,536; marginal +512; union
  4,608, fingerprint `d8f1b4e1…`; recovered bits/keys `0/0`. Raw q0 was
  registered and ingested into the same live selector by generation 722, with
  status-20 count 22. H126 is supported.
- **Artifacts:** [result](O1C0144_P034_P244_EXACT_GAIN_RESULT_20260722.json), SHA
  `f9bec3dd495eabd393eff0888d209a9629487d0cc4ccde8db1a743d7d8216599`,
  and [17/17 capsule](../runs/20260722_065240_O1C-0144_exact-p034-p244-m245-gain-v1/RUN.md),
  manifest SHA `f45d791d9e98131c6742dc133b05f847f184e4905742f7f016a567f987ab4b46`.

## O1C-0141 prospective finalization — corrected output-only head does not transfer

- **Outcome:** `PROSPECTIVE_COMPLETE`, with no recovery or inverse claim. The
  corrected continual run ended naturally at step 1,784 after 17,968 examples.
  A fresh, pre-encoded and disjoint panel of four anchors × all 256 coordinate
  flips was scored using only public counter/nonce and final output.
- **Result:** target sign is `502/1024 = 0.490234375`, exact 95% CI
  `[0.4591931739,0.5213318592]`, one-sided `p=0.744158554`; mean pivot rank is
  `130.540039` versus uniform `128.5`, flip BCE `0.705113173`, bit accuracy
  `0.512569427`, and exact keys `0`. The sealed step-660 baseline is better on
  the paired headline metrics (sign `493/1024`, rank `128.172852`, BCE
  `0.693021953`, bit accuracy `0.522251129`); target-minus-baseline BCE is
  `+0.012091219` and bit accuracy is `-0.009681702`.
- **Boundary:** this closes only the corrected raw public-output-only inverse
  head. It does not close proof-receipt learning or other attacker-valid O1
  architectures. Runtime was `36.244835 s`, peak RSS `369,115,136 B`.
- **Artifacts:** [result](O1C0141_PROSPECTIVE_256_FLIPS_STEP1784_20260722.json),
  SHA `9b3f2018d37d0089ccc7889507c81f4a7d5e6710723082d0d6f9a8daef73e413`,
  scientific payload `bef48dc029e3e297cf13d7d04d021f3d425ed4a5e6398881d07f1af791f02e84`,
  and [17/17 capsule](../runs/20260722_071544_O1C-0141-PROSPECTIVE_prospective-256-flips-step1784-final-v1/RUN.md),
  manifest `5285fe6b4d64d3c5d038ed5b4a969d9ad0dfe996e1ca1cbd3bed35adb5b33aa4`.

## O1C-0146 — selected three-pivot cube adds 512 exact keys

- **Outcome:** `EXACT_P034_P110_P244_THREE_PIVOT_M244_GAIN`. O1C-0145's
  bounded update 8 selected the unique missing `P034×P110×P244` cube corner.
  The sole full-round q0 returned status 20 / exact M247 in `43.961938 s`
  (`44.547071 s` including load), peak RSS `351,043,584 B`; q1 never started.
- **Exact accounting:** all six pivot orders converge byte-identically on M244
  SHA `e2470369…`, freeing `1..8,34,110,244,256`. The prior 4,608-key union and
  new 4,096-key subcube overlap in 3,584 keys, so the marginal is +512 and the
  exact combined union is 5,120 (`d6b4b745…`). Recovered bits/keys are `0/0`.
- **Artifacts:** [result](O1C0146_P034_P110_P244_EXACT_GAIN_RESULT_20260722.json),
  SHA `dec706e862f0e79ba09ad3070b708840a01ebf4c6ada5f0af426a80392e58b72`,
  and [17/17 capsule](../runs/20260722_070347_O1C-0146_exact-p034-p110-p244-m244-cube-gain-v1/RUN.md),
  manifest `72d607901a73a39a6ac59efec281f7beee36eb265d413500a9b3ace92bdd4206`.

## O1C-0147/0148 — recursive M244 q0 returns bounded UNKNOWN

- **Selection:** O1C-0147 ingested the cube's +512 receipt into the same
  `10,296 B` state at update 9 and selected `RECURSIVE_DISTILL_M244`, querying
  the sealed M244 falsifying mask itself instead of filling another lattice
  face. [Preflight](O1C0147_RECURSIVE_M244_ROUTER_PREFLIGHT_20260722.json) SHA
  `18be532d96203f9939507503a2a67ebd72117233df373aca11ce5dffdecbcb0e`.
- **O1C-0148 result:** the direct one-query run returned status 0 after
  `115.967392 s` q0 work / `116.384158 s` including load, `4,099` conflicts,
  `12,470` decisions, `311,137,379` propagations and `411,779,072 B` peak.
  There is no strict subset, same-M244 confirmation, new domain gain, recovered
  bit or key. Do not replay the identical uninjected q0.
- **Artifacts:** [result](O1C0148_RECURSIVE_M244_Q0_RESULT_20260722.json), SHA
  `3209caae59f78a385793e5bcef4de3ed3700d28de6ba8533b79e544040ea7932`,
  and [17/17 capsule](../runs/20260722_072039_O1C-0148_recursive-m244-q0-status0-finalization-v1/RUN.md),
  manifest `67b1496c30b302d8bcdace844afd77a46f5a5ed57336b8514f4c89dc875ac329`.

## O1C-0149/0150 — bounded receipt memory reactivates M244 immediately

- **Selection:** O1C-0149 ingested O1C-0148 status 0 into the bounded state,
  which remains exactly `10,296 B` at update 10 with a 5,120-key external exact
  attic, and selected `PERSISTENT_REUSE_INJECT_M244`. The preflight made zero
  scientific solver calls. [Preflight](O1C0149_PERSISTENT_M244_REUSE_PREFLIGHT_20260722.json)
  SHA `33eec814624b0123320ab36deea5ea5656137e634c11523919b2f427cf157134`.
- **O1C-0150 outcome:** the same full-round M244 query returns status 20 and the
  byte-identical M244 SHA `e2470369…` in `14,360 µs`, with zero conflicts,
  zero decisions, `19,651` propagations, `204,210,176 B` peak and `0.447651541 s`
  total including load. Against O1C-0148 this is about `8,075×` less raw q
  wall, `15,833×` fewer propagations and `260×` less total wall.
- **Boundary/next:** this supports exact persistent receipt reuse at same-core
  reactivation, not a strict subset, domain gain, bit/key recovery or global
  novelty. Exact union stays 5,120. Raw receipt was ingested by the live selector
  at generation 874 / status-20 count 24. O1C-0151 should ingest it as bounded
  update 11, then issue one persistent narrower-deletion q1; q0 is not another
  scientific result.
- **Artifact:** [result](O1C0150_PERSISTENT_M244_REUSE_Q0_RESULT_20260722.json),
  SHA `73529437e2a77ae9a1f15638e8e6589f923dece2e5ca3295463d6b24590892c6`,
  and [17/17 capsule](../runs/20260722_073031_O1C-0150_persistent-m244-reuse-proof-work-v1/RUN.md),
  manifest `4d54acee6693349f3e758145f4fb7d49051dfeee387dd94f46333096e16abb46`.

## O1C-0151/0152 — first same-PID persistent deletion returns status 0

- **Selection:** O1C-0151 ingested O1C-0150's measured exact-reuse reward once.
  The bounded state remains exactly `10,296 B` at update 11, SHA `f9e158be…`,
  with the external exact attic unchanged at 5,120 keys. It selected
  `PERSISTENT_M244_FIRST_128_DELETION`: reactivate M244 at q0 and issue one
  genuinely narrower 128-variable drop as q1 in the same native PID. The
  preflight made zero scientific solver calls.
- **O1C-0152 q0:** injected M244 reactivates again at status 20 in `11,414 µs`,
  with zero conflicts/decisions and `19,651` propagations. The result is the
  byte-identical M244; this repeats the required within-transaction starting
  state and is not promoted as another proof-reuse experiment.
- **O1C-0152 q1:** the 128-variable drop leaves an M116 query and returns status
  0 after `4.496016 s`, `4,096` conflicts, `49,560` decisions and `12,219,113`
  delta propagations. The complete two-query same-PID transaction takes
  `5.098146916 s`, peaks at `412,729,344 B`, writes exactly one boundary command
  and never starts q2.
- **Boundary:** q1 provides telemetry only: no status-20 subset, new exact
  domain gain, recovered bit or key. The exact union remains 5,120. This refutes
  only the first 128-drop as an exact-gain action at this boundary; it does not
  close persistent hierarchical deletion. The raw two-row transcript was
  observed ingested by the living selector at generation 990; later live
  generations may advance.
- **Artifacts:** [O1C-0151 preflight](O1C0151_PERSISTENT_M244_DELETION_PREFLIGHT_20260722.json),
  SHA `a677584446c99462bc69013041f9cab78a190fb2cc27e05031c7674981df260a`;
  [O1C-0152 result](O1C0152_PERSISTENT_M244_DELETION_Q1_RESULT_20260722.json),
  SHA `81aa91016de9a4a5a47dee4296853348457d743e50a26f47657a1cff0604cfd7`;
  [17/17 capsule](../runs/20260722_075819_O1C-0152_persistent-m244-same-pid-m116-status0-v1/RUN.md),
  manifest `7005bb1875ff8affca5ca1fbc35f1d2e0d32b4d3ed121d4f5c7586d61bc9a291`.

## O1C-0153 — causal proof-receipt O1 arm is ready but resource-deferred

- **Outcome:** `GO_IMPLEMENTATION_READY_SCIENTIFIC_RUN_DEFERRED_RESOURCE_GATE`.
  Seventeen frozen sources contribute 1,162 honest query rows: 482 train, 591
  development, 84 test and five late diagnostics. No source crosses splits and
  the late diagnostic rows are excluded from model/hyperparameter selection.
- **Causal contract:** the proposal reads prior state without update, the
  current receipt is hidden from its current prediction, and only afterward does
  that receipt update future state. Batch-1 state is exactly `320 B`, independent
  of stream length; the model has `13,373` trainable parameters.
- **Boundary:** this is a preflight, not a learned result. Scientific training,
  test evaluation and deployment have not run; there are zero scientific solver
  calls and no speedup, exact core, domain, bit, key or global-novelty claim.
- **Artifact:** [preflight](O1C0153_PROOF_RECEIPT_STREAM_PREFLIGHT_20260722.json),
  SHA `b98574409be7c21fdbbe6c5733001c5ec2c3e85840f167265481e00108925384`.

## O1C-0154/0155 — active resident continual-proof-loop pivot

- **Active design:** O1C-0154 preflights one resident native PID rather than a
  succession of one-shot wrappers. After reactivated M244 q0 and the retained
  M116/status-0 q1 receipt, q2 tests the complementary M128 half. Later commands
  follow a block-64 hierarchy.
- **Causal boundary:** every emitted status-20 or status-0 receipt must be fully
  ingested into the bounded selector before the next boundary command is issued.
  Status 0 records telemetry and continues the resident process; it no longer
  terminates the scientific loop. SAT still requires public Full-Round
  verification before any recovery claim.
- **Next:** complete O1C-0154 preflight, then launch O1C-0155. No result, new
  exact gain, key/bit recovery or global novelty is claimed at preflight time.

## O1C-0154 — resident receipt-before-command loop preflight passes

- **Outcome:** `GO_ONE_PID_RECEIPT_BEFORE_COMMAND_PROOF_LOOP`. All `18/18`
  focused tests pass. O1C-0152's M116/status-0 event is consumed exactly once as
  bounded update 12; serialized selector state remains exactly `10,296 B`, SHA
  `3dd4cd64847f692e3a1d94f0c275c51cbbec05b76894489f8b07e464bb5ff8b0`.
- **Contract:** one native PID; status 0 continues; every receipt is fsynced and
  selector-ACKed before exactly one next boundary command; a status-20 gain or
  SAT holds the live PID for exact-union accounting or public verification.
  There is no scientific wall timeout.
- **Boundary/artifact:** zero scientific solver calls, target/reveal reads, new
  exact gain or recovered bits/keys. [Preflight](O1C0154_RESIDENT_PROOF_LOOP_PREFLIGHT_20260722.json),
  SHA `1ed2cbeb8c112ece251fd81403161356ea7db198f146882dd4841aee8164359c`.

## O1C-0155 — LIVE same-PID milestone through Q018

- **Immutable snapshot:** at `2026-07-22T08:36:30+02:00`, native PID `74006`
  is alive and the run is nonterminal. Q000..Q018 completed under 19 boundary
  commands. Query scheduler generations are strictly increasing from 1132 to
  1183; selector ACK is 1189. Later mutable runtime ordinals may be higher.
- **Coverage/invariant:** all 18 deletion masks are unique, with zero repeats.
  The hierarchy contains `2×128`, `4×64`, `8×32` and `4×16` masks. Status
  counts are one status-20 q0 plus 18 status-0 deletion queries. Thus the
  same-PID, receipt-before-command, strictly advancing-generation and
  UNKNOWN-continues mechanisms are achieved through Q018.
- **Work/boundary:** aggregate query work is `73,742` conflicts, `667,618`
  decisions, `1,751,544,945` propagations and `576.439974 s`; peak RSS is
  `514,572,288 B`. No process signal, target/reveal read, new exact gain or
  recovered bit/key occurred. Exact union remains 5,120. H130 stays `ACTIVE`:
  its intermediate mechanism invariant is achieved, but its terminal status20
  subset/SAT endpoint is not.
- **Next/artifact:** continue the existing PID and handle only a status20/SAT
  boundary specially; do not relaunch or call Q018 terminal. [Immutable Q018
  milestone](O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q018_20260722.json), SHA
  `7aaed5db048f05d9fe16ce72746c81a084accb804ca8322a0a616bfbcc2c2c92`,
  commit `00da251`.

## O1C-0155 — LIVE same-PID milestone through Q030

- **Immutable snapshot:** at `2026-07-22T08:51:20+02:00`, PID `74006` remains
  alive and nonterminal. Q000..Q030 completed under 31 boundary commands;
  scheduler generations increase strictly `1132..1242`, selector ACK is 1251,
  and later mutable runtime ordinals may be higher.
- **Coverage/work:** 30 unique deletion masks, zero repeats, distributed as
  `2×128 / 4×64 / 8×32 / 16×16`; statuses are one status-20 q0 and 30 status-0
  deletions. Aggregate query work is 122,897 conflicts, 949,314 decisions,
  4,208,495,428 propagations and 1,442.191381 s; peak RSS is 514,572,288 B.
- **Boundary:** receipt-before-command and UNKNOWN-continues remain achieved;
  no target/reveal, process signal, exact gain, bit or key occurred. The live
  per-query scheduler is O1C-0128; the 10,296-B O1C-0154 state is the
  preflight/router state rather than the driver of each query.
- **Artifact:** [immutable Q030 milestone](O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q030_20260722.json),
  SHA `f8a9d43307d90baf43e28acf0ad36f2f6362680c4e6a4cfb7930e6932c201773`,
  commit `3ebe0e7`.

## O1C-0157 — cold `{9,10}` pair transfer is UNKNOWN

- **Prospective choice:** four independent mature O1C-0131 streams accepted
  the same `{9,10}` deletion at q126. Before the new call, O1C-0157 sealed one
  fresh M244-injected M242 query, its exact candidate/masks, CaDiCaL 3.0.0,
  seed zero, 4,096-conflict boundary and the conditional +12,288-key projection.
  The four q126 receipts were selection evidence only, never logical
  antecedents for M242.
- **Outcome:** status 0 after 4,096 conflicts, 13,586 decisions, 260,149,743
  propagations and 108.059198 s query work (108.557728 s including load), at
  305,659,904 B peak. Raw stdout/stderr were persisted before validation;
  stderr is empty. There is no failed core or SAT model.
- **Boundary/breadcrumb:** exact union remains 5,120 and gain/bits/keys remain
  `0/0/0`. Classify only this cold state and budget as `UNKNOWN-AT-BUDGET`;
  M242 and any larger-budget context-free result remain open.
  The four late-run successes now motivate H132: repeat the exact mask only via
  an explicit receipt-linked same-PID retry after controlled resident history,
  and report cumulative/intervening work so extra budget is not confused with
  cross-query proof-state transfer.
- **Artifacts:** [result](../scratch/o1c0157_m244_p009_p010/O1C0157_M244_P009_P010_RESULT_20260722.json)
  SHA `c7b463cb21f5012abc9efd61e555e331266abcc0f6dc6341e8042919ecae844b`;
  [preflight](../scratch/o1c0157_m244_p009_p010/O1C0157_M244_P009_P010_PREFLIGHT_20260722.json)
  SHA `354d9377ba758ee112f5b857f4fc52e1254aba7f12e1794079ea604650ea17b7`;
  source/preflight commit `41ba9ba`, result commit `35c3265`.

## O1C-0155 — LIVE same-PID milestone through Q062

- **Immutable snapshot:** at `2026-07-22T09:56:29+02:00`, PID `74006` remains
  alive and nonterminal. Q000..Q062 completed under 63 boundary commands;
  scheduler generations increase strictly `1132..1479`, selector ACK is 1488,
  and later mutable runtime ordinals may be higher.
- **Coverage/work:** all 62 deletion masks are unique, with zero repeats,
  distributed as `2×128 / 4×64 / 8×32 / 16×16 / 31×8 / 1×4`; statuses
  are one status-20 q0 and 62 status-0 deletion queries. Aggregate query work is
  `253,987` conflicts, `1,448,099` decisions, `14,078,476,409` propagations and
  `4,988.544298 s`; peak RSS is `514,572,288 B`.
- **Boundary:** the resident O1 Living Exact Search mechanism remains `PROVEN`:
  same PID, receipt-before-command, strictly advancing generations and
  UNKNOWN-continues all hold through Q062. The run and its exact-gain/SAT
  endpoint remain active; no process signal, target/reveal, new exact gain,
  recovered bit or recovered key occurred at this snapshot.
- **Artifact:** [immutable Q062 milestone](O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q062_20260722.json),
  SHA `5294d896319560ab5e50cb0e319a453b1a031964b3b6d731434717e3c4935111`,
  commit `a28be4a`.

## O1C-0158 — launch-state record (superseded by the terminal result below)

- **Experiment:** the sealed explicit-mask protocol issues the exact
  M244-minus-`{9,10}` M242 query as immediate receipt-linked retries inside one
  resident CaDiCaL instance. The query identity and `4,096`-conflict
  per-attempt boundary stay fixed while surviving proof state compounds; there
  is no scientific wall timeout.
- **Interpretation at launch:** `ACTIVE` / `OPEN`. A status-0 receipt advances the living
  stream and does not falsify M242 or warm-state compounding. No mutable retry
  ordinal is promoted into this ledger. A future status20 requires exact
  marginal accounting against the current attic; SAT requires independent
  eight-block public verification.
- **Artifact:** [sealed preflight](../scratch/o1c0158_resident_m242_compounding/O1C0158_RESIDENT_M242_COMPOUNDING_20260722_PREFLIGHT.json),
  SHA `b81b07b11fde3e52521a7d24512acbf7f85712e6996d289144092dba7c843618`,
  source/preflight commit `7170d62`. This was the pre-result boundary; the
  later terminal O1C-0158 entry below is authoritative.

## O1C-0159 — paid M245 clauses expand the exact attic 2.5×

- **Sources:** five unique, already-paid status-20 rows on the byte-identical
  Full-Round A518B K4,4 formula are promoted: `P034_Q126`
  (`28bdf9a2…`), `P110_Q126` (`e67f242c…`), `P159_Q126`
  (`641c85b2…`), `P244_Q126` (`71fc4a7b…`) and `P034_P110_Q124`
  (`2ae507aa…`). The q125 zero-conflict refeed is provenance for the last
  clause, not a sixth clause.
- **Exact result:** complete enumeration of every one of the `2^16 = 65,536`
  full 256-bit keys in the coordinate union proves the old 5,120-key attic and
  the five M245 subcubes exclude **12,800 distinct complete keys**. This is
  `+7,680` and `2.5×`; each promoted clause contributes 1,536 keys beyond the
  old attic, and the promoted clause subcubes are pairwise disjoint. Combined
  full-key fingerprint is
  `2a726d32f6559f8bb20e566222d5392a48b94929f2367c44fb1f01ddb5579cf3`.
- **Classification/boundary:** `PROVEN` exact domain exclusion, not key
  recovery. The promotion consumed zero new solver or Full-Round calls, pages,
  target/reveal reads, process interventions, recovered bits or recovered keys.
- **Capsule:** [O1C-0159 exact union](../scratch/o1c0159_m245_union_promotion/O1C0159_M245_UNION_PROMOTION_20260722.json),
  SHA `f2ebb17b6fe87e87dcc4ec0ae0bba0a73c115dfc8ef0ba06ac0550d4937f9206`;
  generator SHA `f49a53b4bf76a09e2522998cbaacf48c86b0807876ccfc622b88807b824b625b`;
  commit `88d6f8b`.

## O1C-0158 — resident same-M242 compounding proves the exact core

- **Outcome:** the exact M242 query that was cold `UNKNOWN-AT-BUDGET` in
  O1C-0157 and again at resident attempt 0 stayed in one native PID through 16
  status-0 receipts, each fsynced, ingested and ACKed before the next identical
  command. Attempt 16 returned status 20 and adopted the full M242 core.
- **Work:** 17 attempts, 67,132 conflicts, 153,747 decisions,
  6,971,710,669 propagations, `2,689.590083 s` native query wall and
  `2,690.513704 s` total wall at `279,117,824 B` peak. The terminal proof used
  1,588 conflicts, 1,877 decisions, 198,223,433 propagations and `73.190318 s`.
- **Classification:** same-query resident proof-state compounding, the M242
  core and new exact domain gain are `PROVEN`. This is not a key-recovery or
  equal-total-budget memory-off speed claim; cold O1C-0157 remains locally
  `UNKNOWN-AT-BUDGET`.
- **Artifacts:** [result](../scratch/o1c0158_resident_m242_compounding/O1C0158_RESIDENT_M242_COMPOUNDING_20260722_RESULT.json)
  SHA `611b19f5ecf0f1de09b2adca8016ec062e72eb4209329ebcecb814cf4a1881f5`;
  live SHA `dd33d4b49c267011d592371475405c58980331fc4c867004a1163b3140129639`;
  clause SHA `5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f`;
  commit `86fb155`.

## O1C-0160 — resident M242 expands the exact attic to 18,944

- **Exact result:** exhaustive enumeration of all 65,536 assignments in the
  sealed coordinate universe reproduces the O1C-0159 12,800-key attic and the
  16,384-key M242 cube. Their intersection is 10,240; the marginal gain is
  **+6,144** and the exact union is **18,944 complete keys**.
- **Boundary:** `PROVEN` exact Full-Round domain exclusion with zero new solver
  or Full-Round calls, pages, target/reveal reads, recovered bits or keys.
- **Artifact:** [capsule](../scratch/o1c0160_m242_union_promotion/O1C0160_M242_UNION_PROMOTION_20260722.json)
  SHA `7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb`;
  commit `a920f5c`.

## O1C-0161 — resident M242-to-M240 ladder proves exact M240

- **Target:** inject the proven M242 clause, drop O1-selected coordinates
  `{225,246}` and repeat exact M240 mask
  `00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f`
  (clause SHA `609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558`)
  in one resident PID after each status-0 receipt.
- **Outcome:** attempts 0..105 returned status 0 in the same native PID `82070`;
  attempt 106 returned status 20 with the exact M240 core. All 107 receipts used
  the same query and retained the resident solver state.
- **Work:** `438,214` cumulative conflicts, `791,022` decisions,
  `53,855,841,732` propagations and `20,891.325370 s` native query wall at
  `378,290,176 B` peak.
- **Exact result:** exhaustive enumeration of 262,144 complete assignments gives
  65,536 M240 keys, 16,384 overlap with the 18,944-key attic, **+49,152 marginal
  keys** and an exact **68,096-key union**.
- **Classification/boundary:** exact M240 and its domain gain are `PROVEN`. No
  key was recovered and no equal-total-budget memory-off speedup is claimed.
- **Artifact:** [result](../scratch/o1c0161_resident_m240_compounding/O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json)
  SHA `d13bcbfc84f5a896b765910bb33164e80f122c3e09b4609d88d9b21a762c7259`.
- **Next/live:** O1C-0162 is now running in controller/native PIDs
  `33578/33637`: exact M240 is injected and `{251,252}` defines the repeated
  M238 query. Attempt 0 returned status 0 at 4,098 conflicts, 17,917 decisions,
  188,955,356 propagations, `77.489122 s` and `217,579,520 B`; this is local
  `UNKNOWN-AT-BUDGET`, and the resident loop continues. Its conditional endpoint
  is `+196,608` marginal keys / a 264,704-key union. Sealed GO preflight SHA is
  `687679a87cdc3f8b970fab9584dcecb41d7379565ba06b9cf1317f4dad814dc6`.
  O1C-0164 Q171 is disqualified by the positive M240 terminal and remains unused.

## O1C-0162 — resident M238 `{251,252}` reaches its natural local boundary

- **Outcome:** all 128 identical M238 windows return status0 in native PID
  `33637`; the process ends naturally with `524,380` conflicts, `1,298,853`
  decisions, `52,715,006,092` propagations and `23,981.684727 s` native query
  wall at `453,443,584 B` peak.
- **Breadcrumb:** the resident trajectory changes materially without reaching
  status20. Last-eight versus first-eight decisions fall `55.151128%`, while
  propagations rise `39.591971%` and propagations/decision rise `211.249679%`.
  O1C-0169 later shows why this is not yet the productive O1C-0161 signature:
  O1C-0162's maximum cost-adjusted K is only `1.4767898331877847`.
- **Classification:** `{251,252}` is `UNKNOWN-AT-BUDGET` only. No exact gain is
  promoted, and no earlier exact rung or living-mechanism result changes.
- **Artifact:** [terminal summary](O1C0162_RESIDENT_M238_COMPOUNDING_TERMINAL_20260722.json),
  result SHA `dcf80f18aaf0d8b543c5e46091dcdc17fe0a16fc4132b49b12e8c7c9bc8b764b`,
  commit `0e0e8ff`.

## O1C-0166 — live alternative M238 `{25,235}`

- **Target:** start cold from proven O1C-0161 M240, retain no O1C-0162 process
  state, and repeat the next disjoint frozen-order pair in native PID `42472`
  for at most 512 status0 windows without timeout.
- **Entry-time exact prefix (later mutable):** receipts 0..15 were status0 and causally ACKed. The
  baseline `0..7` has median `P/conflict=70,976.021240`,
  `D/conflict=3.814918`, `wall-us/propagation=0.477199`. Block `8..15` yields
  `RP=1.326633`, `RD=1.065291`, `RW=1.322310`, structural `1.188802` and
  `K=0.899034`.
- **Interpretation:** still `OPEN`; the first block is
  `NOT_GREEN_YET_INCONCLUSIVE` and cannot stop or switch the PID. Later mutable
  receipts may already exist. Status20 would add up to `+196,608` exact keys;
  SAT requires independent public verification.

## O1C-0167 — third disjoint M238 successor prepared fail-closed

- **Conditional action:** only a canonical natural O1C-0166 terminal with 512
  status0 receipts, all ACKs, terminal footer and absent run lock can authorize
  a fresh proven-M240 query on `{200,18}`. Any live, malformed, SAT or status20
  parent refuses.
- **Geometry:** target coverage `262,144`, unavoidable overlap `65,536`, maximal
  marginal `+196,608`, projected union `264,704`.
- **Gate:** 26/26 zero-science tests, Ruff/Pyright clean; validate-only reports
  `WAITING_FOR_O1C0166_NATURAL_512_STATUS0_TERMINAL`. Commit `4b82d32`.
- **Later zero-call current-attic rebase:** commit `995e354` pins O1C-0171,
  reconstructs all 24 clauses / 85,504 exact keys and changes only conditional
  accounting to overlap 65,536 / marginal 196,608 / union 282,112, fingerprint
  `f2366b8e…`. The `{200,18}` target, O1C-0166 natural-512-status0/ACK/footer/
  no-lock gate, executor and scientific command remain unchanged;
  validate-only remains `WAITING`, `launchable=false`. 27/27 tests and an
  independent review pass. The 264,704 value above remains the historical
  launch projection, not the current overlay.

## O1C-0168 — matched M240 memory-off control prepared (superseded by completed result below)

- **Question:** can one fresh deterministic replay of the exact O1C-0161 r0
  identity canonically reproduce cold status0 while the audited same-PID arm is
  already known to reach status20 at r106?
- **Contract:** native capacity remains its required 512, while the executor
  permits exactly one scientific command: Command0, Receipt0 fsync+ingest,
  ACK0, durable STOP1, footer query-count1/next-sequence2. Every archived
  resident receipt r0..r106 is audited for one PID, identical identity,
  contiguous retry/generation chain, `106×status0 → status20` and footer totals.
  The sealed snapshot is passed through execution; it is never reread after
  process start.
- **Gate:** 16/16 tests, Ruff/Pyright, canonical mutation tests and an actual
  zero-query native-header smoke pass. Trajectory SHA `9d79fe1b…`, validate-only
  payload SHA `3af4f49d…`, commit `7ddd623`. This was the pre-execution state;
  the completed, independently audited result at commit `30a2bf0` below now
  supersedes its OPEN classification.

## O1C-0169 — productive-compounding trajectory breadcrumb

- **Formula:** exact eight-receipt medians define RP (propagations/conflict), RD
  (inverse decisions/conflict), RW (wall/propagation) and
  `K=sqrt(RP*RD)/max(1,RW)`. GREEN requires two adjacent disjoint windows with
  `K>=1.75`, `RP>=1.5`, `RD>=2`, `RW<=1.25`; structural score is retained
  separately under system contention.
- **Retrospective result:** O1C-0161 first qualifies at `40..47 + 48..55`, well
  before r106 status20; O1C-0162 never qualifies. This supports a routing
  breadcrumb only, not predictive validity or a causal claim.
- **Live rule:** O1C-0166 may create one immutable candidate capsule after r23.
  `NOT_GREEN_YET_INCONCLUSIVE` never authorizes stopping; the positive reference
  itself did not qualify before r55.
- **First immutable live candidate:** the sealed O1C-0166 prefix through r23
  preserves block `8..15` at `K=0.8990342510` and adds block `16..23` at
  `RP=1.4196087681`, `RD=1.0915558718`, `RW=0.8063804720`,
  `K=1.2448221907`. Decision remains `NOT_GREEN` with routing interpretation
  `NOT_GREEN_YET_INCONCLUSIVE`; it authorizes neither stop nor switch. Candidate
  capsule SHA is
  `6570c0ec0d44664bd3983862dcb8e933f78030b7b8156dd91ac0fa7e66523992`.
- **Later live breadcrumb, kept separate from the immutable candidate:** a
  read-only evaluation of the causally ACKed status0 prefix through r31 gives
  block `24..31` RP/RD/RW/K
  `1.5024234207/1.1635940169/0.8751359408/1.3221992676`. RP crosses its component
  threshold for the first time, but RD and K do not; no gate changes and the
  live process is untouched.
- **Artifact:** [immutable reference capsule](../scratch/o1c0169_productive_compounding_score/O1C0169_PRODUCTIVE_COMPOUNDING_REFERENCE_20260723.json),
  SHA `0f4a282223ca1f0d19f22d31511b929479b4ca1a9329c42896d63a3d0235df12`,
  payload SHA `ec96bd582354d7edabc454fdb795d83b8c724f93c76ab578da3a05ad050e20ae`,
  18/18 tests, commit `006d6af`, zero solver calls.

## O1C-0170 — two natural exact M244 terminals expand the attic

- **Inventory:** a systematic read-only scan recovered two already-paid,
  naturally terminal same-formula M244 clauses omitted from the O1C-0161
  68,096-key attic: O1C-0126 BYTE_FORWARD (`ce2d4fe2…`) and O1C-0131 P159
  (`2469322d…`).
- **Exact result:** complete `2^19=524,288` full-key enumeration proves
  BYTE_FORWARD contributes `+1,536`, P159 contributes `+2,048`, and their new
  parts are disjoint. The exact union is **68,096 → 71,680**, total `+3,584`.
- **Boundary:** `PROVEN` exact Full-Round domain exclusion from already-paid
  clauses; zero new solver/Full-Round calls, process actions, target/reveal
  reads, recovered bits or recovered keys.
- **Artifact:** [capsule](../scratch/o1c0170_natural_m244_union_promotion/O1C0170_NATURAL_M244_UNION_PROMOTION_20260723.json)
  SHA `71bd4fa1e5110e684edde26945abf8c6aef34b21c6d48a90d4f474a42e58a211`,
  payload SHA `2e839b81a1b4819ff466cdccbb1ccd11352b72a86ade44f0fa9ef5bb23a27f4f`,
  generator SHA `8b426fb55712c8feba09f9009823ed5f6f343e5cdb3dcc365b384ba452bb8ab5`,
  24/24 tests plus independent review, commit `1c7281b`.

## O1C-0171 — six further paid live M244 receipts expand the attic

- **Inventory:** six further unique status-20 M244 clauses were present in
  already-paid live transcripts but absent from the exact attic:
  O1C-0127 CORE_HASH/WORD_BITPLANE q249, O1C-0130 q249, and O1C-0131
  P034/P110/P244 q250/q250/q251.
- **Exact result:** literal full-subcube union gives sequential marginals
  `+3,072/+3,072/+1,536/+2,048/+2,048/+2,048`, hence
  **71,680 → 85,504**, total `+13,824`. Across O1C-0170/O1C-0171 the paid
  evidence adds **17,408** exact keys over O1C-0161. Final full-key SHA is
  `b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b`.
- **Subsumed control:** exact O1C-0136 adaptive q248 covers 4,096 keys, all
  4,096 already in the final union, for zero marginal; it is retained as a
  control and never double-counted.
- **Boundary:** `PROVEN` exact Full-Round domain exclusion, zero new solver or
  scientific calls. O1C-0166's immutable launch preflight remains untouched;
  its future terminal accounting uses a separate current-attic overlay.
- **Artifact:** [capsule](../scratch/o1c0171_live_m244_union_promotion/O1C0171_LIVE_M244_UNION_PROMOTION_20260723.json)
  SHA `60baa5ef6769ba6e6ac07da0dca191cb5a677d6b68e7e34c0135807769cc078f`,
  payload SHA `93594b195a6fa5f37031c19182a6486b194de362ee51359c3941d8579b32b4c5`,
  generator SHA `621ea61f9b200d82aa439df23a4548dbe333906b169cc1f01c428313ee9b5c03`,
  11/11 tests plus independent review, commit `2628e53`.

## O1C-0172 — current-attic overlay for the unchanged live M238 target

- **Question:** after O1C-0171 expands the exact attic, what would the already
  live O1C-0166 `{25,235}` target add if it later returns exact status20,
  without touching or reinterpreting its immutable launch contract?
- **Isolation:** only the committed O1C-0171 capsule/generator and immutable
  O1C-0166 preflight/query are read. No live JSONL, ACK, lock, PID, selector,
  process or solver call is inspected or changed.
- **Exact result:** independent literal reconstruction gives 24 current clauses,
  85,504 keys / SHA `b806410c…`; the unchanged target covers 262,144, overlaps
  65,536, contributes conditional `+196,608` and yields **282,112**, union SHA
  `25ecda69e1bf559935e53ec53a33f96847906630149a6f261b63421d8de6fda1`.
- **Boundary:** `PROVEN_ZERO_SCIENCE_REPROJECTION`. This supersedes 264,704
  only for post-terminal accounting; it does not create an exact M238 clause,
  recovered bit/key, process result or routing signal. The immutable launch
  68,096/264,704 projection remains historical provenance.
- **Artifact:** [capsule](../scratch/o1c0172_live_m238_projection_rebase/O1C0172_LIVE_M238_PROJECTION_REBASE_20260723.json)
  SHA `a8a1a0fdcc17885ea8619449d5bd36bad8212596f5bc1d79b4f9ad56d319b442`,
  generator SHA `2e96b794ef58da9365980662c848b40d5c983c16330b81c80264ff3ea1cee12c`,
  10/10 tests plus independent review, commit `26fb873`.

## O1C-0173 — immutable O1C-0166 checkpoint through sequence 31

- **Boundary:** one `os.pread` reads exactly the first 51,202 bytes of the
  append-only O1C-0166 LIVE file: header plus contiguous status0 receipts
  `0..31`, SHA
  `13117cb48dbd99f0b277f76d474f727eb82f082348cb53462822435fe07dfa31`.
  Nothing after receipt31 is read, hashed or interpreted, so later appends do
  not change the checkpoint.
- **Exact score:** under the unchanged O1C-0169 definition, block `24..31`
  yields RP `1.5024234207234581`, RD `1.1635940169037902`, RW
  `0.8751359407637166` and K `1.3221992675878858`. RP crosses 1.5 and the RW
  cost guard passes; RD and K remain below their thresholds, so the block is
  not green.
- **Interpretation:** the r23 capsule and `NOT_GREEN_YET_INCONCLUSIVE` decision
  remain immutable. O1C-0173 is descriptive, defines no negative horizon and
  authorizes no stop, switch, process signal, command, ACK or selector action.
- **Artifact:** [capsule](../scratch/o1c0173_o1c0166_seq31_checkpoint/O1C0173_O1C0166_SEQ31_CHECKPOINT_20260723.json)
  SHA `126e00285f2d143c8bd850cf4fce9b7ab4783f85c0009ffe1c16dc9da5f20aa0`,
  generator SHA `f0a36e9582aeb6dd1473a2ccddaf96d53ce29796f2357d32b2e7697ac3810712`,
  11/11 tests plus independent review, commit `b28ed9b`.

## O1C-0174 — immutable O1C-0166 checkpoint through sequence 39

- **Boundary:** one 63,703-byte `os.pread` seals header plus contiguous status0
  receipts `0..39`, SHA
  `dd22003742a6ada4f316ab3c8cb2a2478ce32dd172c31ab9f063ff20de2913d9`.
  Later appends are ignored and prefix mutation/truncation fails closed.
- **Exact score:** block `32..39` yields RP `1.5220651446680435`, RD
  `1.427609253634344`, RW `0.7221161091817897`, K
  `1.474080827214843`. RP and RW pass; RD/K do not, so the block remains
  non-green.
- **Same-horizon localization:** O1C-0166 lies strictly between eventually
  successful O1C-0161 and terminal-negative O1C-0162 on K/RP/RD. RP is only
  `0.0317367552` below the successful arm while the RD gap is `0.4457044020`;
  decision release is therefore the main component gap at this horizon.
- **Boundary of interpretation:** descriptive only; zero solver/scientific
  calls or process actions and no predictive, causal, stop, switch, routing,
  key or bit claim.
- **Artifact:** [capsule](../scratch/o1c0174_o1c0166_seq39_checkpoint/O1C0174_O1C0166_SEQ39_CHECKPOINT_20260723.json)
  SHA `91465e7665e291204a876c40317cf74c2f0be3fcbd7e08d91c244e20cc5f2793`,
  generator SHA `22ea13204ff548f038a38a524f5acf2ca36a7a9b4efd897521655db1ff671022`,
  11/11 tests plus independent review, commit `4a6093c`.

## O1C-0175 — combined immutable O1C-0166 checkpoint through sequence 55

- **ROI decision:** r47 had been scored but no artifact had yet been written
  when r55 arrived, so both paid blocks were sealed once rather than creating
  two nearly identical checkpoint implementations.
- **Boundary:** one 88,693-byte `os.pread` seals header plus 56 contiguous
  status0 receipts `0..55`, SHA
  `121ac63765852bf0ecd12e37bc4d878d22448807035eedb377a4163379f90b46`.
  Block SHAs are `ee4dc356…` for `40..47` and `32aec547…` for `48..55`.
- **Exact scores:** block `40..47` has RP/RD/RW/K
  `1.4663846658/1.7215781472/0.5994946493/1.5888661982`; block `48..55`
  has `1.4545499285/1.7623809741/0.4831224690/1.6010843575`. Both pass only
  the separate load-sensitive RW guard and remain non-green.
- **Trajectory:** absolute K is strictly monotone across all six disjoint
  post-baseline blocks:
  `0.899034→1.244822→1.322199→1.474081→1.588866→1.601084`. At both new
  horizons O1C-0166 is strictly between O1C-0162 and O1C-0161 on K/RP/RD;
  its lower RW is recorded but not treated as a causal rank.
- **Next discriminator:** no adjacent double-green exists through r55. Observe
  block `56..63` descriptively; because both latest blocks are non-green, a
  new adjacent double-green pair can end no earlier than r71. Continue the
  same PID unchanged.
- **Boundary of interpretation:** immutable zero-science checkpoint only; no
  negative horizon, prediction, causal guarantee, stop, switch, routing,
  key/bit or recovery claim.
- **Artifact:** [capsule](../scratch/o1c0175_o1c0166_seq55_checkpoint/O1C0175_O1C0166_SEQ55_CHECKPOINT_20260723.json)
  SHA `136b118e5a5393389c3b3236bf1e6288ad091103b7b764ea509ca553d0fb0975`,
  generator SHA `818d01f74f126e98e268d24c4818d183b94582a1fdc7bd7bac6669ea30b9b3f0`,
  10/10 tests plus independent review, commit `21069f7`.

## O1C-0176 — immutable O1C-0166 mechanism transition through sequence 71

- **Boundary:** one 113,671-byte `os.pread` seals header plus 72 contiguous
  status0 receipts `0..71`, SHA
  `069d2938e7e0d7150ddefc55736a7fe85ab65fa823a6170537b7b1ec8591c66c`.
  Nested prefixes through r55/r63 and both new eight-receipt blocks are pinned;
  later live appends are neither read nor interpreted.
- **First gate transition:** block `56..63` yields RP/RD/RW/K
  `1.4309166569/2.1400100793/0.4520144654/1.7499074457`. RD passes for the
  first time and RW passes, while K misses 1.75 by only `0.0000925543368`.
  The exact K-squared gap is
  `123296494275477089/380625074922518691856`, just
  `0.0105773588%` of the threshold.
- **Mechanism localization:** block `64..71` yields
  `1.2894555149/2.3032300281/0.4550761088/1.7233434544`. RD strengthens and
  remains above gate, but RP drops below even the same-horizon terminal-negative
  O1C-0162 reference, producing the first K decline. The score therefore
  correctly withholds GREEN; implication pressure, not decision release, is
  now the localized component bottleneck.
- **ROI policy:** neither block is green and no terminal occurred. Stop creating
  a checkpoint every eight receipts. The next immutable observation is the
  first natural nonzero/terminal/SAT result, first GREEN block, new K maximum
  above `1.7499074456632`, or fixed fallback r95. The existing PID continues
  unchanged; this policy creates no controller, command, ACK or routing action.
- **Boundary of interpretation:** immutable zero-science descriptive checkpoint
  only; no causal-generalization, exact M238, key/bit, recovery, stop or switch
  claim.
- **Artifact:** [capsule](../scratch/o1c0176_o1c0166_seq71_checkpoint/O1C0176_O1C0166_SEQ71_CHECKPOINT_20260723.json)
  SHA `87e82b7ad7891b832e0e50e1a05a9dcf574cd6110b9c13beeda00d107d89e677`,
  generator SHA `1e6474bd4daa6c34c576766776a84df8ac2de10ab45bba6ca4468115d1928269`,
  exact 11/11 tests plus independent raw-Fraction/hash review, commit `bc9dd2d`.

## O1C-0177 — fixed sequence-95 fallback preserves the cooling trajectory

- **Boundary:** one bounded `os.pread` seals exactly 151,135 bytes, header plus
  receipts `0..95`, SHA
  `8d5d35e9429c06fcc20fa4126b3351770c90826b858447d02c59c91765f37893`.
  All 96 receipts are status0, ACKed and ingested in unchanged native PID
  `42472`; later live bytes are not read or interpreted.
- **Result:** blocks `72..79`, `80..87` and `88..95` yield K
  `1.7189085105`, `1.7065671380` and `1.6419231689`. All are NOT_GREEN and
  below the pinned r63 maximum `1.7499074457`; the final block has
  RP/RD/RW `1.3929906367/1.9353408570/0.3921696901`.
- **Decision:** this is the prospectively fixed r95 fallback, not a negative
  routing gate. Cooling does not authorize a stop or switch. Continue the same
  PID to natural endpoint/SAT, first GREEN, a new K maximum or r127.
- **Boundary of interpretation:** zero scientific/solver calls, zero process,
  command, ACK or selector writes, and no exact-core, bit, key, recovery,
  causal or predictive claim.
- **Artifact:** [capsule](../scratch/o1c0177_o1c0166_seq95_fallback/O1C0177_O1C0166_SEQ95_FALLBACK_20260723.json)
  SHA `c41926b207f9a0188a09fc5c011224699ea1ab7536cea59fc71ac8e9bb893a38`,
  generator SHA `2b8154b21897a9c53e02c6522c31d91c7e680a645261eea8db89867bb50a677d`,
  exact 15/15 tests, commit `3a2607f`.

## O1C-0178 — paid exact-core inventory closed at the frozen snapshot

- **Question:** are qualifying, already-paid exact clauses still hidden in the
  project snapshot after O1C-0170/O1C-0171?
- **Frozen census:** the 2,299-path project-only JSON/JSONL snapshot contains
  52 raw-schema status20, width-at-most-245 occurrences: `41` authoritative
  scientific rows, `3` byte copies and `8` toy rows. Formula gating and
  canonical literal-SHA deduplication leave exactly **21 unique paid exact
  clauses**: M245=`9`, M244=`10`, M242=`1`, M240=`1`.
- **Closure:** the frozen inventory and current chain have empty set
  differences. Bounded replay opens exactly the 21 pinned candidate paths,
  clips mutable sources to paid prefixes and reads no post-snapshot,
  DEVELOPMENT or reveal-bearing path. The exact attic independently
  reconstructs to **85,504 keys**, SHA `b806410c…`, with **zero new exact
  keys**.
- **Claim:** `PROVEN_ZERO_SCIENCE_PAID_EXACT_CORE_INVENTORY_CLOSURE` at this
  snapshot only. Future status20 artifacts are not covered. No solver,
  Full-Round, reveal, page, process, bit, key or recovery operation occurred.
- **Artifact:** [capsule](../scratch/o1c0178_paid_exact_core_inventory_closure/O1C0178_PAID_EXACT_CORE_INVENTORY_CLOSURE_20260723.json)
  SHA `3086503f18b438cb05a4628f76a350937d851d2107f5d1b62377b87afbdc2dad`,
  pinned generator SHA
  `41ae22cc7d8e5027e287016eed24165321f75db42f50b07b1f00cbfc176e56d0`,
  21-clause fingerprint
  `8d23658a279f45e2f6fdf22dcc9e6b3b464217577cc83f533557dea860a9028d`,
  exact 15/15 tests, repair commit `594a1da`.

## O1C-0179 — sequence-111 rebound triggers a new K-maximum event

- **Boundary:** one bounded `os.pread` seals exactly 176,183 bytes, header plus
  receipts `0..111`, SHA
  `e3aa4348a1ef827b314fd99e688a9c9fc6ddf6da559532a45d3a6a86f4f982a1`.
  All 112 receipts are contiguous status0 and causally ACKed in unchanged PID
  `42472`.
- **Result:** block `96..103` remains NOT_GREEN at K `1.6538195030`.
  Block `104..111` reaches RP/RD/RW/K
  `1.4317182362/2.1914177201/0.3849106925/1.7712969014`, strictly above the
  pinned r63 K maximum but still NOT_GREEN solely because RP is below `1.5`.
  Exact K-squared improves by the positive fraction
  `18473817678546508508255725/245282006367427390229733423`.
- **Decision:** the predefined new-K-maximum event fires descriptively. It
  proves that the r95 cooling interval did not freeze trajectory movement, but
  authorizes no stop, switch or endpoint forecast. Continue to first GREEN,
  terminal/SAT, K above `1.7712969013969997`, or r127.
- **Artifact:** [capsule](../scratch/o1c0179_o1c0166_seq111_kmax_event/O1C0179_O1C0166_SEQ111_KMAX_EVENT_20260723.json)
  SHA `40ff702512162a377306ea984bd85ad030176d12781b978ae008b5e0afd12a7d`,
  generator SHA `a5c86b2bce4455831b32626fdee0e645de9fc1e24c9feb4718b61b1f22c240e5`,
  exact 17/17 tests, commit `2763251`.

## O1C-0180 — r119 new maximum and r127 first GREEN dual event

- **Boundary:** one bounded `os.pread` seals exactly 201,255 bytes, header plus
  receipts `0..127`, SHA
  `bc586cb17108de3df1886c98f777e5d35c541f67346f436487a8a6bfe82d97ef`.
  ACKs `0..127` are contiguous and ingested; all 128 receipts are status0 in
  unchanged native PID `42472`. No byte after r127 is read.
- **r119 event:** block `112..119` reaches RP/RD/RW/K
  `1.3246950338/2.4486478100/0.3803307196/1.8010307031`, a strict new K
  maximum, but remains NOT_GREEN solely because RP fails.
- **r127 event:** block `120..127` reaches
  `1.5177997792/2.0380727864/0.4001840334/1.7588025543` and passes all four
  guards. It is O1C-0166's first GREEN block and independently the fixed r127
  fallback. The same-horizon terminal-negative O1C-0162 comparator remains
  NOT_GREEN at K `1.2583275462` and `1.4629212379`; O1C-0161 has no valid
  post-r106 horizon and is not fabricated.
- **Decision:** the first-GREEN event is consumed and sealed, but status remains
  0 and the exact M238 endpoint remains open. Continue the same PID only to a
  natural terminal/SAT, K above `1.8010307030625372`, or sparse fallback r159.
  A later GREEN is not another first-GREEN event.
- **Boundary of interpretation:** the prospective event conjunction fired on
  this live identity, strengthening the trajectory breadcrumb. It still makes
  no causal, endpoint-predictive, routing, exact-core, bit, key or recovery
  claim and authorizes no process action.
- **Artifact:** [capsule](../scratch/o1c0180_o1c0166_seq127_fallback/O1C0180_O1C0166_SEQ127_FALLBACK_20260723.json)
  SHA `db3c40558cda0c2408fc08587de3aa86b96872f86ef083c0bab9bb7a5c64ae36`,
  generator SHA `a91ccf093fda008523f393dfe4ecfcbbc69bd594d8aadf9e2bbeb081293a5833`,
  exact 19/19 tests, commit `b4dfcd6`.

## O1C-0155 — resident proof loop reaches natural hierarchical completion

- **Terminal:** at `2026-07-23T04:07:11+02:00`, native PID `74006` emits its
  natural footer and exits. The sealed lifecycle contains 489 queries, final
  width 244, SAT/UNSAT/UNKNOWN `0/1/488`, zero accepted shrinks and terminal
  `hierarchical_deletion_complete`.
- **Work:** `1,999,165` conflicts, `3,994,677` decisions,
  `191,460,476,799` propagations and `816,660,480 B` peak RSS. The final q488
  is status0 at attempted width243, leaving active width244.
- **Interpretation:** the receipt-before-command same-PID continual mechanism
  remains `PROVEN`; its exact-gain/SAT endpoint closes locally with no strict
  subset, key or recovery. This natural completion frees the exact-search core
  without invalidating any prior exact rung or Q062 mechanism evidence.
- **Artifact:** O1C-0184 [self-contained capsule](../scratch/o1c0184_o1c0155_terminal_capsule/O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json)
  SHA `96bdb94db85de6ce7bfd00f0c38ec91bfc0e0df6eba13766109b83d189ec0408`;
  [frozen result](../scratch/o1c0184_o1c0155_terminal_capsule/frozen/O1C0155_RESIDENT_PROOF_LOOP_RESULT_20260722.json)
  SHA `adf08537958df0004596d5188a87f95a5c0875e395537c07a1bab7aafcb9a568`;
  [frozen transcript](../scratch/o1c0184_o1c0155_terminal_capsule/frozen/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl)
  SHA `ac26ec91f9eefc51368ea2d69591186240568345521d3459cd28fc794946df0f`;
  14/14 package tests plus 19/19 fresh-Git archive audit; initial commit
  `e0422be`, fresh-checkout repair `6bb801b`.

## O1C-0168 — matched cold r0 control proves the frozen-identity causal bridge

- **Execution:** after O1C-0155 naturally freed one exact-search core, the
  prepared control runs exactly once in fresh native PID `94781`. Its sole M240
  query returns status0 after `4,097` conflicts, `16,104` decisions,
  `230,175,886` propagations and `43.712642 s` native receipt wall
  (`44.063026 s` total). ACK0, STOP1 and the one-query footer are exact; PID is
  reaped and stderr is empty.
- **Deterministic match:** the observed scientific receipt SHA
  `8fe82d22965883b58920a5168807b603065f18816fbea6d5e1bd091b95d1b59c`
  is byte-semantically identical to archived O1C-0161 r0 after excluding only
  PID and wall time; `mismatch_fields=[]`. Formula, executable, seed, injected
  M242 clause, M240 mask and selector order are frozen.
- **Causal result:** the fresh process is deterministically cold r0/status0,
  whereas the archived identical one-PID trajectory is 106 status0 receipts
  followed by exact M240/status20 at r106. Causal memory-on/off benefit is
  therefore `PROVEN` for this exact frozen M240 identity and equal-total-budget
  geometry. It does not generalize to other queries and claims no new exact
  key-domain gain, bit, key or recovery. In particular, the matched equal-budget
  memory-off question remains `OPEN` for O1C-0158's distinct M242 identity.
- **Artifact:** [result](../scratch/o1c0168_m240_memory_off_control/O1C0168_M240_MEMORY_OFF_CONTROL_20260722_RESULT.json)
  SHA `8d4224aada1b5c413addda6f59e3a45aef0082955f4bc4a04c756aef07889d87`;
  classification `DETERMINISTIC_MATCHED_COLD_R0_CONTROL`; independent audit
  PASS, commit `30a2bf0`.

## O1C-0181 — r135/r143 new-K-maximum chain after first-GREEN

- **Boundary:** one bounded `os.pread` seals exactly 226,327 bytes, header plus
  receipts `0..143`, SHA
  `913f11348081bde0069ec496903bc92efe15554219f01833847a34d1a7ad9e9a`.
  All 144 receipts are status0 and causally ACKed in unchanged PID `42472`.
- **r135:** block `128..135` reaches RP/RD/RW/K
  `1.4676140445/2.4196197047/0.3934162297/1.8844277277`, strictly raising the
  pinned K maximum while remaining NOT_GREEN solely because RP misses.
- **r143:** block `136..143` reaches
  `1.5101741793/2.3535850842/0.3872868537/1.8852913364`, passes all guards and
  raises K again. This is repeat GREEN; first-GREEN remains r127.
- **Boundary:** O1C-0161 ends at r106 and O1C-0162 at r127, so no same-horizon
  comparator exists and none is fabricated. Both events are descriptive only;
  no process action, endpoint, causal, predictive, bit, key or recovery claim.
  Continue to natural terminal/SAT, K above `1.8852913363595016`, or r159.
- **Artifact:** [capsule](../scratch/o1c0181_o1c0166_seq143_kmax_chain/O1C0181_O1C0166_SEQ143_KMAX_CHAIN_20260723.json)
  SHA `5f2e3f548d68d9fdbeca2f61f21fd8a462801f389a85503d98dc4fe87cc452b8`,
  generator SHA `980b2f344a1365843188353240ea4fe77502772df14cd2e487cd8c8c28b0f1ee`,
  18/18 tests, commit `3912996`.

## O1C-0182 — r151 new K maximum and independent r159 fixed fallback

- **Boundary:** one bounded `os.pread` seals exactly 251,399 bytes, header plus
  receipts `0..159`, SHA
  `886bedd189d2196a6d30d66629dee555b474e0838b11931725b9bbb947d2921a`.
  All 160 receipts are status0, causally ACKed and ingested in unchanged native
  PID `42472`; no process inspection, signal, command, ACK or selector write is
  performed.
- **r151 event:** block `144..151` reaches RP/RD/RW/K
  `1.4443793148/2.7919465272/0.3715386281/2.0081408845`. Exact K-squared
  strictly exceeds the pinned r143 maximum, but the block remains NOT_GREEN
  solely because RP is below `1.5`.
- **r159 fallback:** block `152..159` reaches K `1.9148575348`, below the r151
  maximum, and is NOT_GREEN solely on RP. It creates no metric event; r159 is
  nevertheless sealed because the fallback horizon was fixed prospectively
  and fires independently of metric state.
- **Boundary:** no same-horizon comparator exists after archived O1C-0162 ends
  at r127, and none is fabricated. Status remains 0: no exact M238 core, SAT
  model, endpoint, routing action, bit, key or recovery is claimed. Continue
  unchanged to natural terminal/SAT, K above `2.008140884457963`, or r191.
- **Artifact:** [capsule](../scratch/o1c0182_o1c0166_seq159_kmax_fallback/O1C0182_O1C0166_SEQ159_KMAX_FALLBACK_20260723.json)
  SHA `40dad17da80ef34f4ed4e51b4031cbab979aedb6729a1f0bf2bd2b9c5ba8c5f1`,
  generator SHA `ce46b7ad5f84d75cc9a76e7a01b49e4389c487b91f76283f66ca11c16db4bdc2`,
  18/18 tests, independent audit PASS, commit `59c99c5`.

## O1C-0183 — r175 repeat GREEN raises the K maximum

- **Boundary:** one bounded read seals exactly 276,471 bytes, header plus
  receipts `0..175`, SHA
  `a8458a8941d4ef09ac77c1e6612f7b5cb73a40f6ec8b59ad299cf414bd58b7df`.
  All 176 receipts are contiguous status0, causally ACKed and ingested in the
  unchanged native PID `42472`.
- **r167 non-event:** block `160..167` reaches K `1.896215074887071` and is
  NOT_GREEN solely because RP fails; it remains below the pinned r151 maximum.
- **r175 event:** block `168..175` reaches RP/RD/RW/K
  `1.6326794272/2.4952703605/0.3642224720/2.0184094190`, passes every guard,
  repeats GREEN and strictly raises the K maximum to `2.018409419023735`.
  Repeat GREEN itself is not another first-GREEN event; the strict K increase
  is the consumed event.
- **Boundary of interpretation:** status remains 0. No exact M238, terminal,
  SAT, causal, predictive, routing, bit, key or recovery claim follows; no
  process action is authorized. Continue to natural terminal/SAT, K above the
  new maximum, or fixed fallback r191.
- **Artifact:** [capsule](../scratch/o1c0183_o1c0166_seq175_kmax_green/O1C0183_O1C0166_SEQ175_KMAX_GREEN_20260723.json)
  SHA `7f871052f953beb071025e48ea8e864744cf89e23047aaea6f618a65f8d1de4e`,
  generator SHA
  `e08638cb382f6452e36254a3736823222988f483299a74c289c77503a48f6d9e`,
  commit `7fca50f88f43861d4056abb665431d5e96d41a03`.

## O1C-0184 — self-contained O1C-0155 terminal evidence package

- **Purpose:** freeze the already-completed O1C-0155 terminal evidence so
  verification no longer depends on mutable or untracked research files.
  This is packaging with zero new science, not a new mechanism or endpoint
  result.
- **Frozen evidence:** the 445,999-byte, 491-line transcript has SHA
  `ac26ec91f9eefc51368ea2d69591186240568345521d3459cd28fc794946df0f`;
  the 1,566-byte result has SHA
  `adf08537958df0004596d5188a87f95a5c0875e395537c07a1bab7aafcb9a568`.
  They preserve 489 queries, final width244, status counts `0/1/488`,
  zero accepted shrinks and `hierarchical_deletion_complete`.
- **Claim:** `ZERO_SCIENCE_TERMINAL_LOCAL_NO_GAIN_ENDPOINT_EVIDENCE`.
  O1C-0155's living mechanism remains separately `PROVEN`; the package adds
  zero solver/scientific calls, exact keys, bits, recovery or causal claim.
- **Artifact:** [capsule](../scratch/o1c0184_o1c0155_terminal_capsule/O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json)
  SHA `96bdb94db85de6ce7bfd00f0c38ec91bfc0e0df6eba13766109b83d189ec0408`,
  generator SHA
  `0633a5d316ff5285d3f4f0843906a270f5b060ffa4b31e55f1db3bbcc600aa61`,
  exact 14/14 package tests plus 19/19 fresh-Git archive audit; initial commit
  `e0422be`, fresh-checkout repair `6bb801b`. Verification materializes files
  at mode 0644, validates their hashes, then enforces mode 0444.

## O1C-0185 — sealed r191 fixed-fallback checkpoint

- **Known boundary:** the natural r191 fixed fallback covers 192 contiguous
  status0 receipts. Block `184..191` has K `1.9515057699793372` and exact
  K-squared
  `29951979169012565346304/7864766724874327092171`.
- **Guards:** K/RP/RD/RW are `T/F/T/T`, so the block is NOT_GREEN solely
  because RP fails. It remains below r175's `2.018409419023735` maximum and
  creates no new maximum, terminal or SAT event.
- **Decision:** r191 is consumed only because it was fixed prospectively.
  Status0 authorizes no endpoint, stop, switch, causal, predictive, bit, key or
  recovery claim. The next sparse fallback is r223; the higher-K and natural
  terminal/SAT triggers remain unchanged.
- **Artifact:** [capsule](../scratch/o1c0185_o1c0166_seq191_fallback/O1C0185_O1C0166_SEQ191_FALLBACK_20260723.json)
  SHA `2956509c97961ce2eca4060bcb3b5e8ffaeb4612a227a9246b0f1000ba4a80a3`;
  generator SHA
  `d8163e31c4171a7a9c40a38eb8e9bdcab0da62faa38bf21e9f5b481e882e7dfe`;
  audited commit `573ad3f0fe312432368151302fd72b977da6e22e`, recorded at
  `2026-07-23T05:07:15+02:00`.

## O1C-0186 — immutable r199 predefined new-K-maximum checkpoint

- **Sealed boundary:** all 200 receipts through r199 are contiguous status0.
  Block `192..199` has K `2.126809550829623` and exact K-squared
  `919786329448894273372160/203343243489689663062467`.
- **Event:** exact K-squared improves over r175 by the positive fraction
  `670107540447172511011707620105/1491307553845261586899675354914`.
  Guards K/RP/RD/RW are `T/F/T/T`, so the block is a strict new K maximum but
  remains NOT_GREEN solely because RP fails.
- **Boundary:** there is no terminal or SAT; status0 authorizes no exact M238,
  endpoint, stop, switch, causal, predictive, bit, key or recovery claim.
  The new-K event does not reset the absolute fallback. Continue only to
  natural terminal/SAT or the r223 metric block/fixed fallback.
- **Artifact:** [capsule](../scratch/o1c0186_o1c0166_seq199_kmax/O1C0186_O1C0166_SEQ199_KMAX_20260723.json)
  SHA `847904ea5295d8ba5269100d30cf8674bce886272e01b6e5c9b0206cf16b34c8`;
  generator SHA
  `e0b6cb83cf20621181ae8f84eded9a4b8adb29d5a503ae386764c4fbdc2e47db`;
  audited commit `c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8`, recorded at
  `2026-07-23T05:22:06+02:00`.
- **Verification:** 21/21 tests plus independent full-build audit PASS. The
  corrected regeneration accounts for exactly four ordered bounded reads:
  LIVE `301,543`, ACK `123,044`, LIVE `314,079`, ACK `128,180`, totaling
  866,846 bytes; unique ACK coverage is 200 and validation occurrences are 392.

## O1C-0166 live post-seal observation — r215 no event

- **Bounded evidence:** header plus receipts `0..215` is 339,151 bytes with SHA
  `b2b8c9624c9387bd8022a32790cd81b839cffb132425455251d4c69309b38b8e`;
  block `208..215` is 12,536 bytes with SHA
  `13f2f996b63db4128c734e53b91c1ddfc7800bef0016ed7c350417dfc6b05429`;
  ACK `0..215` is 138,452 bytes with SHA
  `b127e50057edce9ac9a4035b4a3c6aef18707128ba0234748b7496c7b91812ea`.
  All 216 receipts are contiguous status0 and causally ACKed in native PID
  42472.
- **Latest block:** block `208..215` has K `1.9609768672487757`, exact
  K-squared `149985776352780886353920/39003639559236802805703`, and guards
  K/RP/RD/RW `T/F/T/T`; it is NOT_GREEN solely because RP fails. Its exact
  K-squared delta from the sealed r199 maximum is
  `-268658082575288352560158720/396315981561405153308748183`.
- **Decision:** no new maximum, first-GREEN, terminal, SAT or fallback event
  fires through r215. Leave the live PID untouched and observe natural
  terminal/SAT or r223, the next metric block and absolute fixed fallback.

## O1C-0187 — immutable r223 absolute fixed-fallback checkpoint

- **Sealed boundary:** all 224 receipts through r223 are contiguous status0.
  Block `216..223` passes every K/RP/RD/RW guard (`T/T/T/T`) and is repeat
  GREEN at K `2.097090103983019`, exact K-squared
  `472417785879752981905/107421709184239073592`.
- **Sole event:** the block remains below the retained r199 maximum
  `2.126809550829623`; its exact K-squared delta is
  `-561369467077958168687462335/4471924610825255070069774264`.
  First-GREEN was consumed at r127, and there is no new maximum, terminal or
  SAT. The absolute r223 fixed fallback is therefore the only event.
- **Boundary:** repeat GREEN and the fixed fallback are descriptive only.
  Status0 authorizes no exact M238, endpoint, stop, switch, causal, predictive,
  bit, key or recovery claim. The next absolute fallback is r255.
- **Artifact:** [capsule](../scratch/o1c0187_o1c0166_seq223_fallback/O1C0187_O1C0166_SEQ223_FALLBACK_20260723.json)
  SHA `cbae452dc639a5ba40f73430ba47ffbf159ad57e5f9794c815b221297628373c`;
  generator SHA
  `5e88a93fba7aefe24bd3e72fd148de319b53b9cb6db94df2f7559ccf22138940`;
  audited commit `6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8`, recorded at
  `2026-07-23T05:49:47+02:00`.
- **Verification:** 11/11 tests plus independent audit PASS. Full regeneration
  retains O1C-0186's four bounded reads and adds the O1C-0187 LIVE/ACK reads:
  LIVE `3/967,309`, ACK `3/394,812`, combined `6/1,362,121`. Unique ACK
  coverage is 224 and full-regeneration validation occurrences are 616.

## O1C-0166 live post-seal observation — r231 no event

- **Bounded evidence:** header plus receipts `0..231` is 364,223 bytes with SHA
  `b2c32ffc3adcb5bad26fc2b67ca1ab1038ec72180879946fe57c1eb14162a4e3`;
  block `224..231` is 12,536 bytes with SHA
  `677c66c01a50e1f6fc071409ffd71df8dd39d73b94399b8916d8aa405e64dbab`;
  ACK `0..231` is 148,724 bytes with SHA
  `98bbe39c89d119ca9bec20c416ad92b1d2d732abea4af5f5936d18ae3a379387`.
  All 232 receipts are contiguous status0 and causally ACKed in native PID
  42472; ACK231 records `2026-07-23T05:56:56+02:00`.
- **Latest block:** block `224..231` has K `2.0277878964018674`, exact
  K-squared `106165850575312460800/25819022179868100747`, and guards
  K/RP/RD/RW `T/F/T/T`; it is NOT_GREEN solely because RP fails. Its exact
  K-squared delta from the sealed r199 maximum is
  `-58439380587261598478130519040/142051713261351959693153319813`.
- **Decision:** no new maximum, first-GREEN, terminal, SAT or fallback event
  fires through r231. Leave the live PID untouched. This observation is
  historical: O1C-0188 later consumes the next new-K event at r247 and
  O1C-0189 consumes the fixed r255 fallback.

## O1C-0188 — immutable r247 predefined new-K-maximum checkpoint

- **Sealed boundary:** all 248 receipts through r247 are contiguous status0,
  causally ACKed and checkpointed. Block `240..247` is the sole new-K event:
  K `2.376537093971352`, exact K-squared
  `343568826580407482880000/60830944122266382384983`, with every
  K/RP/RD/RW guard GREEN.
- **Event:** K-squared is `+24.8625%` above the retained r199 maximum. There is
  no terminal, SAT, core, model or recovery co-event; the new maximum is the
  sole sealing trigger and does not reset the fixed r255 fallback.
- **Artifact:** [capsule](../scratch/o1c0188_o1c0166_seq247_kmax/O1C0188_O1C0166_SEQ247_KMAX_20260723.json)
  SHA `337a5c1e2cff495b37f25206d0a26112c9f350ed4b2cae1e3abe348b3fa2ff7e`;
  generator SHA
  `1b66793911e54de7ddddc608e112a11430f440b259fc35d042c1275f8f0e33b1`;
  audited commit `f24b89f0355fedf2787dd1af166bed26097fac5d`, recorded at
  `2026-07-23T06:17:43+02:00`.
- **Verification:** 18/18 tests PASS. Full regeneration uses eight bounded
  preads totaling 1,910,418 bytes and validates 864 ACK occurrences.

## O1C-0189 — immutable r255 fixed-fallback checkpoint

- **Sealed boundary:** all 256 receipts through r255 are contiguous status0.
  The prospectively fixed r255 fallback is the sole sealing trigger; there is
  no new maximum, terminal, SAT, core, model or recovery co-event.
- **Breadcrumb:** blocks `240..247` and `248..255` are both all-GREEN at K
  `2.376537093971352` and `2.2368804157599635`. Their adjacent-double-GREEN
  outcome is `POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY`: descriptive,
  not a trigger, endpoint forecast, causal result or process action.
- **Artifact:** [capsule](../scratch/o1c0189_o1c0166_seq255_fallback/O1C0189_O1C0166_SEQ255_FALLBACK_20260723.json)
  SHA `97f6f0f4389798d8fbc65eed708c5647bfb17c36a96581679f626295f92d79c4`;
  generator SHA
  `aee22c13392e005ff64823ad505c4f459c794020c791e587c8649bd8b41db449`;
  audited commit `d417fee8fcc56a0c9302b7aa38a429cfa155de12`, recorded at
  `2026-07-23T06:27:59+02:00`.
- **Verification:** 16/16 tests PASS. Full regeneration uses ten bounded
  preads totaling 2,476,403 bytes and validates 1,120 ACK occurrences.

## O1C-0190 — immutable r287 fixed-fallback checkpoint

- **Sealed boundary:** all 288 receipts through r287 are contiguous status0.
  The prospectively fixed r287 fallback is the sole sealing trigger; there is
  no new maximum, terminal, SAT, core, model or recovery co-event.
- **Breadcrumb:** block `280..287` is all-GREEN at K
  `2.2376865449562344`. Together with all-GREEN block `272..279` at K
  `2.155986354961338`, it forms another adjacent-double-GREEN descriptive
  positive breadcrumb. Both values remain below the retained r247 maximum.
- **Artifact:** [capsule](../scratch/o1c0190_o1c0166_seq287_fallback/O1C0190_O1C0166_SEQ287_FALLBACK_20260723.json)
  SHA `a8700eaae06ff4deeca476a1f3b8539ce08eba905a37cbe1d4f1c42794fb58b4`;
  generator SHA
  `1ebd7aa7998f49c440a30e24dac38a64a320e7074ec624aedd47e5494ec1c79b`;
  audited commit `df3b53b01059a49c1727c21b04010ef9e4f84e6b`, recorded at
  `2026-07-23T07:10:13+02:00`.
- **Verification:** 13/13 tests PASS. Full regeneration uses twelve bounded
  preads totaling 3,113,140 bytes and validates 1,408 ACK occurrences. The next
  absolute fallback is r319.

## O1C-0166 live post-seal observation — r311 no event

- **Bounded evidence:** receipts `0..311`, ACKs and checkpoint attempts are
  contiguous and agree: 312 status0 windows in unchanged native PID 42472.
  There is no terminal, SAT, exact core, public model, bit, key or recovery
  event through r311.
- **Post-r255 blocks:** `256..263` is GREEN at K `2.1812898115993753`;
  `264..271` has guards `T/F/T/T` at K `2.1400058714177885`;
  `272..279` is GREEN at K `2.155986354961338`; `280..287` is GREEN at K
  `2.2376865449562344` and is sealed by O1C-0190's sole r287 fallback.
  Subsequent `288..295` has guards `T/F/T/T` at K `1.9568662684240246`;
  `296..303` returns GREEN at K `2.352563232939711` but remains exactly below
  r247's retained maximum `2.376537093971352`, so it creates no new event.
  Block `304..311` has K `2.211082384438965`, exact K-squared
  `147930914455749986140160/30258618284555393588073`, and guards `T/F/T/T`;
  it too remains exactly below r247 and creates no event.
- **Decision:** alternative M238 remains `OPEN`; the exact attic remains
  85,504 and recovered bits/keys remain `0/0`. Leave the live PID untouched.
  Seal next only on an earlier terminal/SAT/new-K event or the absolute r319
  fallback. The r303 sub-boundary was recorded around
  `2026-07-23T07:34:41+02:00`; r311 is the historical bounded freeze that
  precedes O1C-0191.

## O1C-0191 — immutable r319 fixed-fallback checkpoint

- **Sealed boundary:** all 320 receipts through r319 are contiguous status0.
  The prospectively fixed r319 fallback is the sole sealing trigger; there is
  no new maximum, terminal, SAT, core, model or recovery co-event.
- **Breadcrumb:** block `312..319` is GREEN at K
  `2.252948656187314`, exact K-squared
  `269354821551143177820250/53066710218926868582477`, but remains below the
  retained r247 maximum `2.376537093971352`. The preceding block is NOT_GREEN,
  so this repeat-GREEN outcome does not form an adjacent pair and is
  descriptive only.
- **Artifact:** [capsule](../scratch/o1c0191_o1c0166_seq319_fallback/O1C0191_O1C0166_SEQ319_FALLBACK_20260723.json)
  SHA `1b47f8855d1da666f72305dd8cfc30d47af919c26fa2396f309c77f12e08f1c5`;
  generator SHA
  `d86a056c5e92326a6d5f4f42baf956802363c42b66257b84d3689d2d88be4381`;
  audited commit `837026a03b6f3935829e8a7c02dc19d8d23c2ce0`, recorded at
  `2026-07-23T07:54:01+02:00`.
- **Verification:** 18/18 tests PASS. Full regeneration uses fourteen bounded
  preads totaling 3,820,630 bytes and validates 1,728 ACK occurrences. Its
  then-next fixed fallback r351 is later consumed by O1C-0192.

## O1C-0192 — immutable r351 fixed-fallback checkpoint

- **Sealed boundary:** all 352 receipts through r351 are contiguous status0.
  The prospectively fixed r351 fallback is the sole sealing trigger; there is
  no new maximum, terminal, SAT, core, model or recovery co-event.
- **Breadcrumb:** blocks `320..327` and `328..335` are NOT_GREEN solely on RP
  at K `2.123806287446295` and `2.0780769839267355`. Blocks `336..343` and
  `344..351` then turn GREEN at K `2.167950473686391` and
  `2.1382424469109433`; their adjacent-double-GREEN outcome is descriptive
  only, and both remain below the retained r247 maximum.
- **Artifact:** [capsule](../scratch/o1c0192_o1c0166_seq351_fallback/O1C0192_O1C0166_SEQ351_FALLBACK_20260723.json)
  SHA `c8b9fa4e5c184b8d25cc784aaab527acb68611b080e5b8b00adfb8515b4840ed`;
  generator SHA
  `6827f421c52ece04d6bf4d0d86aafa3130fa50e99a35be2874ca6a22d396a764`;
  audited commit `f1b1d847fad129a6404d6c0b86a978afd4bab124`, recorded at
  `2026-07-23T08:38:12+02:00`.
- **Verification:** 20/20 tests PASS. Full regeneration uses sixteen bounded
  preads totaling 4,598,874 bytes and validates 2,080 ACK occurrences. Its
  then-next fixed fallback r383 is later consumed by O1C-0193.

## O1C-0193 — immutable r383 fixed-fallback checkpoint

- **Sealed boundary:** all 384 receipts through r383 are contiguous status0.
  The prospectively fixed r383 fallback is the sole sealing trigger; there is
  no new maximum, terminal, SAT, core, model or recovery co-event.
- **Breadcrumb:** blocks `352..359`/`360..367`/`368..375`/`376..383` are all
  GREEN at K `2.279219065291073`/`2.1083270002180887`/
  `2.2787972339597613`/`2.2875246023047517`. Together with the two GREEN
  blocks sealed by O1C-0192, they form six consecutive GREEN blocks
  `336..383`; every K value remains below the retained r247 maximum. This
  longer streak is descriptive only: the committed score defines only the
  adjacent-double-GREEN outcome and no triple-or-longer routing policy.
- **Artifact:** [capsule](../scratch/o1c0193_o1c0166_seq383_fallback/O1C0193_O1C0166_SEQ383_FALLBACK_20260723.json)
  SHA `4ff7a25215d4eb7db40f632d7c5a183ff5edea93b04fb00184ec9b2a7c8b3ee2`;
  generator SHA
  `41f2a7b97a7ed28c4983f556d2addc198e0e234e322d835f3da212305f6c01cf`;
  audited commit `3d71c6de67e302aebab725d0b042003cf1cff83a`, recorded at
  `2026-07-23T09:26:08+02:00`.
- **Verification:** 22/22 tests PASS. Full regeneration uses eighteen bounded
  preads totaling 5,447,874 bytes and validates 2,464 ACK occurrences. Its
  then-next fallback r415 is later consumed by O1C-0195.

## O1C-0166 historical live post-seal observation — r399 no event

- **Bounded evidence:** receipts `0..399`, ACKs and checkpoint attempts are
  contiguous and agree: 400 status0 windows in unchanged native PID 42472.
  There is no terminal, SAT, exact core, public model, bit, key or recovery
  event through r399.
- **Post-r383 blocks:** block `384..391` is GREEN at K
  `2.3646125710450447`, near but still below r247's retained exact maximum
  `2.376537093971352`; block `392..399` is also GREEN at K
  `2.3356921261642576`. These extend the descriptive GREEN streak to eight
  consecutive blocks `336..399`, without creating a new K maximum or a
  routing/stop/sealing event.
- **Decision:** alternative M238 remains `OPEN`; the exact attic remains
  85,504 and recovered bits/keys remain `0/0`. Leave native PID 42472
  untouched. At this historical sub-boundary, the next observation was r407;
  O1C-0194 later seals that strict new-K event. The eight-block streak remains
  descriptive only, because no triple-or-longer GREEN routing policy exists.

## O1C-0194 — immutable r407 predefined new-K-maximum checkpoint

- **Sealed boundary:** all 408 receipts through r407 are contiguous status0.
  Block `400..407` is the sole new-K sealing trigger; the prospectively fixed
  r415 fallback does not reset or fire at r407. There is no terminal, SAT,
  core, public model or recovery co-event.
- **Event and breadcrumb:** block `400..407` is GREEN at K
  `2.3888807614847307`, exact K-squared
  `344558569565038392166400/60377358658037515985089`. Its exact positive
  K-squared delta over r247 is
  `132689877505475494613957273600/2255758436445580976681394143911`.
  Together with blocks `336..399`, it extends the descriptive GREEN streak to
  nine blocks `336..407`. The strict K increase seals this checkpoint; neither
  GREEN nor the streak authorizes an endpoint, route or process action.
- **Artifact:** [capsule](../scratch/o1c0194_o1c0166_seq407_kmax/O1C0194_O1C0166_SEQ407_KMAX_20260723.json)
  SHA `f733263baeec59db5f008ace5aa3c0e7d6268f2f0fdd7b6de44bd26e4df0b43b`;
  generator SHA
  `79681399c6c3fc5989ddba23f2e70fdad21ec060aa9e2ec2a87c973e608ffa09`;
  audited commit `30ab5de8d0df8c94c037cb2c64b9e87e772bcd1b`, recorded at
  `2026-07-23T10:01:42+02:00`.
- **Verification:** 21/21 tests PASS. Full regeneration uses twenty bounded
  preads totaling 6,349,938 bytes and validates 2,872 ACK occurrences. The
  then-fixed r415 fallback is consumed later by O1C-0195 together with another
  strict new-K event.

## O1C-0195 — immutable r415 fixed-fallback/new-K co-event checkpoint

- **Sealed boundary:** all 416 receipts through r415 are contiguous status0.
  The prospectively fixed r415 fallback and a strict new K maximum fire at the
  same boundary. They are sealing co-events; neither is the sole trigger. There
  is no terminal, SAT, core, public model or recovery co-event.
- **Event and breadcrumb:** block `408..415` is GREEN at K
  `2.4132442581270843`, exact K-squared
  `711774902629044014609981440/122219388791774615347207253`. Its exact
  positive K-squared delta over r407 is
  `530250664581001450512260448122880/4532190340661712456319739141170501`;
  K rises `+1.019870771%` versus r407 and `+1.544565168%` versus old r247.
  Together with blocks `336..407`, it extends the descriptive GREEN streak to
  ten blocks `336..415`. The committed policy defines no triple-or-longer
  routing branch, so the streak and co-event authorize no endpoint or process
  action.
- **Artifact:** [capsule](../scratch/o1c0195_o1c0166_seq415_fallback_kmax/O1C0195_O1C0166_SEQ415_FALLBACK_KMAX_20260723.json)
  is 19,707 bytes with SHA
  `cb9715cec6a362420c0ddabc5e58ee36bf964eee87b683b09d4ac2baf0f0f5ea`;
  [generator](../scratch/o1c0195_o1c0166_seq415_fallback_kmax/generate_checkpoint.py)
  SHA
  `bd4f0b68cd3b38b0cd1417481982e15e2f844ff2978ad984298b264421cf90e7`;
  audited commit `cafe25c5dbc57af6b7f7e23ec3f93d019c32cfdb`, recorded at
  `2026-07-23T10:13:48+02:00`. Classification is
  `IMMUTABLE_ZERO_SCIENCE_R415_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT`.
- **Verification and advance:** 21/21 tests PASS. Full regeneration uses
  twenty-two bounded preads totaling 7,269,690 bytes, validates 3,288 ACK
  occurrences and confirms 416 unique receipts. At this historical seal
  O1C-0166 remains `OPEN`; O1C-0196 later consumes r447 and O1C-0200 ultimately
  freezes its natural 512-status0 terminal.

## O1C-0196 — immutable r447 fixed-fallback/new-K co-event checkpoint

- **Sealed boundary:** all 448 receipts through r447 are contiguous status0.
  The fixed r447 fallback and first strict new K maximum since r415 fire
  together; neither is the sole trigger. There is no terminal, SAT, core,
  public model or recovery co-event.
- **Trajectory:** block `440..447` raises K to `2.463399808900144`, exact
  K-squared `255181887777173288960/42051359329170343059`, from retained r415 K
  `2.4132442581270843`. The co-event remains descriptive and authorizes no
  endpoint, stop, switch or process action.
- **Artifact:** [capsule](../scratch/o1c0196_o1c0166_seq447_fallback_kmax/O1C0196_O1C0166_SEQ447_FALLBACK_KMAX_20260723.json)
  is 34,968 bytes with SHA `94f400576e74dca215777607a6da6f77aaa321ab1e888d891aa06fbc04266a63`;
  [generator](../scratch/o1c0196_o1c0166_seq447_fallback_kmax/generate_checkpoint.py)
  SHA `2a755c9d13ab07aaf1b1a1780bafd0060d33037d1e918edbd33cd6c3e1157ab4`;
  commit `084281996291b8880edc99ef9d8b0c1c6a28ba3c`, recorded at
  `2026-07-23T11:00:03+02:00`. Full lineage uses 24 LIVE/ACK preads totaling
  8,260,195 bytes. The next fixed fallback is r479.

## O1C-0197 — discovery-only baseline-dominance envelope

- **Frozen filter:** baseline r0..7 defines exact medians `BP` and `BD`.
  Evaluation r8..15 passes only when the running propagation floor stays
  `L15>1` and the running decision ceiling stays `U15<1`. The joint
  per-receipt worst-case envelope is stricter than O1C-0169's separate window
  medians.
- **Validation boundary:** O1C-0161 passes retrospectively; O1C-0162 and the
  bounded O1C-0166 prefix fail. O1C-0166's later natural r511 status0 result is
  the predeclared first endpoint-consistent confirmation. It does not make the
  filter endpoint-predictive, causal or routing-valid.
- **Artifact and action:** [capsule](../scratch/o1c0197_baseline_dominance_envelope/O1C0197_BASELINE_DOMINANCE_ENVELOPE_20260723.json)
  is 12,317 bytes with SHA
  `65d13697937ce7d8091dd6df03342fb0fc3f0f6f8236d9c4602ca065eeee044f`,
  commit `87eba005e8880f9bca3737336a1a72ec42420bc4`, recorded at
  `2026-07-23T11:31:56+02:00`. Classification is
  `DISCOVERY_ONLY_PROSPECTIVE_PILOT_FILTER`; it authorizes no action on
  O1C-0166 and only a separately frozen 16-receipt pilot.

## O1C-0198 — immutable r463 predefined new-K checkpoint

- **Sealed boundary:** all 464 receipts through r463 are contiguous status0.
  Block `456..463` is the sole sealing trigger and raises K from the retained
  r447 maximum `2.463399808900144` to `2.5278320875425995`, exact K-squared
  `548851196195577490324480/85893078849884279259183`.
- **Boundary:** no fixed fallback, terminal, SAT, core, model or recovery fires
  at r463. The absolute r479 fallback remains unchanged and no process action is
  authorized.
- **Artifact:** [capsule](../scratch/o1c0198_o1c0166_seq463_kmax/O1C0198_O1C0166_SEQ463_KMAX_20260723.json)
  is 24,014 bytes with SHA
  `9be5d8c3181e4e44a3d7f95dd016617c4c1641d48b4cfc205dd232d1f37f6455`;
  [generator](../scratch/o1c0198_o1c0166_seq463_kmax/generate_checkpoint.py)
  SHA `ad02e92859a0fd530e7213f891ae2758b99180708f7f4e46e4d5ed2738f8823b`;
  commit `26a51025edf8a3ec5dbcda3b58099d7a530591cd`, recorded at
  `2026-07-23T11:24:05+02:00`. Full lineage uses 26 LIVE/ACK preads totaling
  9,286,076 bytes.

## O1C-0199 — immutable r479 fixed-fallback checkpoint

- **Sealed boundary:** all 480 receipts through r479 are contiguous status0.
  The r479 fixed fallback is the sole trigger. Blocks `464..471` and
  `472..479` have K `2.4538273464447293` and `2.4274541842779676`, both below
  retained r463 maximum `2.5278320875425995`.
- **Boundary:** there is no strict new K, terminal, SAT, core, model, recovery
  or process action. The next fixed-or-terminal boundary is r511.
- **Artifact:** [capsule](../scratch/o1c0199_o1c0166_seq479_fallback/O1C0199_O1C0166_SEQ479_FALLBACK_20260723.json)
  is 24,627 bytes with SHA
  `be7b04e922e3f7c04bd00fec63bcc6f1cf0b4adfc467ab59f5ea60d224ecad65`;
  [generator](../scratch/o1c0199_o1c0166_seq479_fallback/generate_checkpoint.py)
  SHA `6f9a5dbd3697c8436514d55fcf5b25cf3bf40f4ddfa0ff3be3efa92df318ace5`;
  commit `f4191f56b7c837bf6b34bae151ccfbbaaaba994f`, recorded at
  `2026-07-23T11:47:33+02:00`. Full lineage uses 28 LIVE/ACK preads totaling
  10,347,333 bytes.

## O1C-0200 — immutable O1C-0166 natural terminal capsule

- **Terminal:** O1C-0166 ends naturally at r511 with exactly 512 status0
  receipts, zero status10/status20, no exact core, public model, recovery or new
  gain, final width240 and graceful `attempt_limit_512_status0`. The narrow
  ledger result is `UNKNOWN-AT-NATURAL-BUDGET`; it does not change any prior
  `PROVEN` rung.
- **Resources:** aggregate work is 2,097,476 conflicts, 3,181,258 decisions,
  221,505,270,521 propagations, 45,899.900906 s native query wall,
  45,905.992947 s total wall and 709,820,416 B peak RSS. The conditional
  O1C-0172 `+196,608` / 282,112-key union is not realized.
- **Routing boundary:** the natural status0 terminal opens only O1C-0167's
  independent preflight. It does not directly authorize that run, a positive
  M236 branch or any endpoint-prediction claim. O1C-0197 becomes
  endpoint-consistent only.
- **Artifact:** [capsule](../scratch/o1c0200_o1c0166_terminal_capsule/O1C0200_O1C0166_TERMINAL_CAPSULE_20260723.json)
  is 21,474 bytes with SHA
  `dc52c1d9db73b0f5ead750c2baad6f7d6b9b5b8cba82e4891d11116498d96c81`;
  [generator](../scratch/o1c0200_o1c0166_terminal_capsule/generate_capsule.py)
  SHA `3bd55a228b86b0b00726be2ae7f0e8e42184747f4c34db96e917e8bf020eb901`;
  frozen result SHA
  `f53ad3eb28d8bf1bd4d0b62a108c1fb5ef7cb73375b4bfd7734c80bb399852b8`;
  commit `b5bdd3f259e2bee3d36b4ebba3c34eabc361079e`, recorded at
  `2026-07-23T12:32:17+02:00`.

## O1C-0201 — immutable O1C-0167 r15 strict-pilot failure

- **Independent launch:** after its own frozen terminal-evidence, lock and
  historical-liveness checks, O1C-0167 records
  `GO_THIRD_PAIR_M238_COLD_SUCCESSOR` for `{200,18}`. This ladder authority is
  independent of O1C-0197.
- **Sealed pilot:** r0..15 contains 16 contiguous status0 receipts, zero
  status10/status20/core/model and no terminal event. Exact envelope values are
  `L15=2479337529190/2396122010321 > 1` and
  `U15=44657287709/44068958208 > 1`; decision violations r8/r9 make the required
  `L15>1 && U15<1` false. O1C-0169 block8..15 is NOT_GREEN at K
  `1.1447460951622164`.
- **Claim boundary:** classification
  `IMMUTABLE_ZERO_SCIENCE_O1C0167_R15_STRICT_PILOT_FAIL` applies only to the
  frozen 16-receipt filter. It claims no endpoint, causal advantage, route,
  key/core gain or process action and does not revoke the independently frozen
  O1C-0167 ladder.
- **Artifact:** [capsule](../scratch/o1c0201_o1c0167_seq015_pilot/O1C0201_O1C0167_SEQ015_PILOT_20260723.json)
  is 6,139 bytes with SHA
  `75722db4ee496c2edbe177ab5de6994ae9901c79d73792c3a834fdc2204ade7e`,
  commit `41e224caac483a84a4fae41dbe5ca5adf804e5e1`, recorded at
  `2026-07-23T13:32:46+02:00`. Bounded LIVE/ACK/checkpoint projection SHAs are
  `198fdb1e…`/`a9f61d68…`/`120fcc31…`; receipt16 is explicitly outside the
  capsule.

## O1C-0202 — immutable O1C-0167 r63 fixed boundary

- **Boundary:** r0..63 contains 64 contiguous status0 receipts and ACKs, zero
  status10/status20/nonempty cores/models and no terminal event. LIVE, ACK and
  checkpoint parity passes.
- **Trajectory:** blocks r8..15 through r56..63 are all NOT_GREEN at K
  `1.1447460952`/`1.1805944302`/`1.2653396106`/`1.2571678406`/
  `1.3872393191`/`1.3988696645`/`1.2821928096`. Best is r48..55; the closing
  block regresses and every adjacent-GREEN flag is false.
- **Provenance note:** the capsule records
  `AUDITOR_READ_BOUNDARY_PROVENANCE_DEFECT`: one broad read-only audit traversed
  checkpoint bytes beyond r63 before bounded reconstruction. No mutation,
  target/reveal read, process/PID action or science/run contamination occurred;
  every published value was recomputed with physical stops at receipt/ACK/
  checkpoint attempt63.
- **Artifact and advance:** [capsule](../scratch/o1c0202_o1c0167_seq063_fallback/O1C0202_O1C0167_SEQ063_FALLBACK_20260723.json)
  is 6,542 bytes with SHA
  `86ec8166b4c259dd1fa4ab858b2acbb4421684d134479bdb66cec26ec3219632`,
  commit `7f5d86b12f197516a362a498b9bd230667b0e961`, recorded at
  `2026-07-23T13:49:28+02:00`. Classification is
  `IMMUTABLE_ZERO_SCIENCE_O1C0167_R63_FIXED_BOUNDARY_NO_GREEN`; local boundary
  `UNKNOWN_AT_R63`, ladder `OPEN`. Continue unchanged to r95 or an earlier
  terminal/SAT/core/model/first-GREEN event.

## O1C-0203 — immutable O1C-0167 r95 new-K fallback

- **Boundary:** r0..95 contains 96 contiguous status0 receipts and ACKs, zero
  status10/status20/nonempty cores/models/GREEN and no terminal event.
  LIVE/ACK/checkpoint parity passes.
- **Trajectory:** new blocks r64..71/r72..79/r80..87/r88..95 have K
  `1.3555769494`/`1.3983123240`/`1.4976020508`/`1.5495842937`. The final two
  are successive strict maxima, with r88..95 improving `+10.774029416992%`
  over O1C-0202's prior best. r80..87 is O1C-0167's first RD-guard pass; RD/RW
  pass in both final blocks while RP/K fail. Every adjacent-GREEN flag remains
  false.
- **Bounded public-read note:** after the physically stopped r95 audit, a root
  schema inspection observed only that later append-only checkpoint attempts
  existed. No mutation, target/reveal read, process/PID action or science/run
  contamination occurred; no later value entered the capsule, and the bounded
  r0..95 projection independently reproduced 172,341 B / SHA `da7ad0c9…`.
- **Artifact and advance:** [capsule](../scratch/o1c0203_o1c0167_seq095_kmax_fallback/O1C0203_O1C0167_SEQ095_KMAX_FALLBACK_20260723.json)
  is 7,647 bytes with SHA
  `503d332263db58b2191bc823295143048204e99a548d97236e74c45a52bc82b5`,
  commit `f2d3606`, recorded at `2026-07-23T14:19:14+02:00`. Classification is
  `IMMUTABLE_O1C0167_R95_FIXED_BOUNDARY_NEW_K_MAX_NO_GREEN`; local boundary
  `UNKNOWN_AT_R95`, ladder `OPEN`. Continue the same PID unchanged to r111 or
  an earlier terminal/SAT/core/model/first-GREEN event.

## O1C-0204 — immutable O1C-0167 r111 cooling fallback

- **Boundary:** r0..111 contains 112 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models/GREEN and no terminal event.
  LIVE/ACK/checkpoint parity passes.
- **Trajectory:** r96..103/r104..111 are NOT_GREEN at K
  `1.5189337314438458`/`1.4797582786688686`, cooling
  `-1.977986119688%`/`-4.506112723359%` from the retained r88..95 peak
  `1.5495842936858215`. The closing block remains `+5.782426783256%` above
  O1C-0202's best, and both tail adjacent-GREEN flags are false.
- **Artifact and advance:** [capsule](../scratch/o1c0204_o1c0167_seq111_fallback/O1C0204_O1C0167_SEQ111_FALLBACK_20260723.json)
  is 5,288 bytes with SHA
  `1c85b6a7c91a721c5ba25461bf507135289f29be20b71858fc6d8566c604ce34`,
  commit `42318fc`, recorded at `2026-07-23T14:37:46+02:00`. Classification is
  `IMMUTABLE_O1C0167_R111_FIXED_BOUNDARY_COOLING_NO_GREEN`; local boundary
  `UNKNOWN_AT_R111`, ladder `OPEN`. Continue the same PID unchanged to r127 or
  an earlier terminal/SAT/core/model/first-GREEN event.

## O1C-0205 — immutable O1C-0167 r127 rebound/new-K fallback

- **Boundary:** r0..127 contains 128 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models/GREEN and no terminal event.
  LIVE/ACK/checkpoint parity passes.
- **Trajectory:** r112..119 is NOT_GREEN at K `1.4784954010438567`.
  r120..127 is also NOT_GREEN but rebounds to a strict new overall maximum
  `1.5634132857444332`, `+0.892432384283%` over r95 and
  `+11.762612728885%` over O1C-0202's best. RD/RW pass while RP/K fail; both
  tail adjacent-GREEN flags are false.
- **Artifact and advance:** [capsule](../scratch/o1c0205_o1c0167_seq127_kmax_fallback/O1C0205_O1C0167_SEQ127_KMAX_FALLBACK_20260723.json)
  is 5,607 bytes with SHA
  `084f97058f1a9451da6c45fc585f7a6244e4e2cb36ce08fc94922ea51f7a1681`,
  commit `082be9c`, recorded at `2026-07-23T14:55:14+02:00`. Classification is
  `IMMUTABLE_O1C0167_R127_FIXED_BOUNDARY_REBOUND_NEW_K_MAX_NO_GREEN`; local
  boundary `UNKNOWN_AT_R127`, ladder `OPEN`. Continue the same PID unchanged
  to r143 or an earlier terminal/SAT/core/model/first-GREEN event.

## O1C-0206 — immutable O1C-0167 r143 near-GREEN/new-K fallback

- **Boundary:** r0..143 contains 144 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models/GREEN and no terminal event;
  LIVE/ACK/checkpoint parity passes.
- **Trajectory:** r128..135/r136..143 are NOT_GREEN at K
  `1.5870841602`/`1.7183272425`. With r120..127 they form three consecutive
  strict maxima. The last is `+8.269446925108%` over r135,
  `+9.90870156759%` over r127 and `0.031672757503093` below K=1.75. RP
  `1.200926788692` and K fail; RD `2.546396843743` and RW `1.017689829828`
  pass; tail adjacent flags are false.
- **Artifact and advance:** [capsule](../scratch/o1c0206_o1c0167_seq143_near_green_kmax/O1C0206_O1C0167_SEQ143_NEAR_GREEN_KMAX_20260723.json)
  is 6,214 bytes with SHA
  `6901c7cdafe017062a1387c9aae05ede1ebb4ee1273548655e762ae1a67fcd81`,
  commit `5dbd623`, recorded at `2026-07-23T15:13:20+02:00`. Local boundary
  `UNKNOWN_AT_R143`, ladder `OPEN`. Continue same PID unchanged to r159 or an
  earlier terminal/SAT/core/model/first-GREEN event.

## O1C-0207 — immutable O1C-0167 r159 first-K-gate checkpoint

- **Boundary:** r0..159 contains 160 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models/GREEN and no terminal event;
  LIVE/ACK/checkpoint parity passes.
- **Trajectory:** r144..151 K `1.7522379130` is O1C-0167's fourth consecutive
  strict maximum, first K≥1.75 and first 3/4-guard block. K/RD/RW pass; RP
  `1.462802815874` alone fails by `0.037197184126` (`+2.54287069467%`
  relative). r152..159 is NOT_GREEN at K `1.5973679658`, cooling
  `-8.838408646427%` from the peak but remaining `+14.189906773175%` above
  O1C-0202's best. Tail adjacent flags remain false.
- **Artifact and advance:** [capsule](../scratch/o1c0207_o1c0167_seq159_first_k_gate/O1C0207_O1C0167_SEQ159_FIRST_K_GATE_20260723.json)
  is 6,190 bytes with SHA
  `4d5b7d1610b27915b50cbda06987e9d5d47d506f44116ed1cab049bfd1983281`,
  commit `f4b2661`, recorded at `2026-07-23T15:32:00+02:00`. Local boundary
  `UNKNOWN_AT_R159`, ladder `OPEN`. Continue same PID unchanged to r175 or an
  earlier terminal/SAT/core/model/first-GREEN event.

## O1C-0208 — immutable O1C-0167 r175 adjacent-K-gate/new-K checkpoint

- **Boundary:** r0..175 contains 176 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models/GREEN and no terminal event;
  LIVE/ACK/checkpoint parity passes.
- **Trajectory:** r160..167/r168..175 are NOT_GREEN at K
  `1.7658520961`/`1.7810370431`. Both pass K/RD/RW and fail only RP, forming
  O1C-0167's first adjacent K-gate/3-of-4 pair. r168..175 sets the strict new
  overall maximum; neither block is GREEN.
- **Artifact and advance:** [capsule](../scratch/o1c0208_o1c0167_seq175_kmax_no_green/O1C0208_O1C0167_SEQ175_KMAX_NO_GREEN_20260723.json)
  is 7,642 bytes with SHA
  `902718bb1f32ef4c1cbf8cf0569e5357cb72676bfa09314b5649029a1651e3a0`,
  commit `e2d6350`, recorded at `2026-07-23T15:52:05+02:00`. Local boundary
  `UNKNOWN_AT_R175`, ladder `OPEN`. Continue same PID unchanged to r191 or an
  earlier terminal/SAT/core/model/first-GREEN event.

## O1C-0209 — immutable O1C-0167 r191 post-peak fallback

- **Boundary:** r0..191 contains 192 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models/GREEN and no terminal event;
  LIVE/ACK/checkpoint parity passes. The bounded checkpoint stops physically at
  receipt/ACK/checkpoint attempt191 and reads no later payload.
- **Trajectory:** r176..183/r184..191 are NOT_GREEN at K
  `1.6908679698`/`1.5602880545`. Both fail K/RP and pass RD/RW; r184..191
  cools another `-7.722655914297%` from r183 and `-12.394407484705%` from
  the retained r168..175 maximum `1.7810370431`. This is two-block post-peak
  cooling, not a permanent trajectory verdict.
- **Artifact and advance:** [capsule](../scratch/o1c0209_o1c0167_seq191_fallback/O1C0209_O1C0167_SEQ191_FALLBACK_20260723.json)
  is 6,660 bytes with SHA
  `9c727e38ecb0cf47e445677f32d04f5fb5780e1be23983f3f8a32f437029d6f1`,
  commit `671f408`, recorded at `2026-07-23T16:09:53+02:00`. Local boundary
  `UNKNOWN_AT_R191`, ladder `OPEN`; no process action or exact gain is
  authorized.

## O1C-0210 — isolated selector-to-`solver.assume()` crossover actuator

- **Architecture finding:** the current resident native loads, authenticates,
  receipts and ACKs `selector.variables`, but `solve_and_emit()` feeds the
  actual solver by iterating static `feed_order_.variables`. Thus the living
  selector is observable state, not an assumption-order actuator, in the
  current O1C-0167 PID.
- **Implementation:** the isolated native preserves natural order by default,
  accepts crossover mode only with the compile-time-frozen boundary sequence
  192, and feeds r192+ through loaded `selector.variables`. The same full
  1..256 set, query mask and candidate literals are retained. Duplicate,
  missing or out-of-range orders, non-192 cutoffs and count mismatches fail
  before any partial `solver.assume()` batch.
- **Validation and boundary:** `make test`, `make isolation-test` and
  `make capsule` pass. The isolation test preserves hash, inode, mtime, mode
  and size of the protected O1C-0156 source/binary and embedded resident
  source across a clean build. The immutable
  [preflight capsule](../scratch/o1c0210_assumption_feed_crossover/O1C0210_ASSUMPTION_FEED_CROSSOVER_PREFLIGHT_CAPSULE_20260723T161720+0200.json)
  is 4,129 bytes, SHA
  `686f3f98acac88fa96dadb4dc9b87c9589fe2b512ace60ad763234b4cd54d785`,
  decision `READY_FOR_FUTURE_ARM_SEALING_NO_LAUNCH`, commit `51c04b2`.
  This proves the actuator implementation only. It cannot retrofit PID50123,
  launches no scientific arm and supplies no core, bit, key or recovery claim.

## O1C-0211 — immutable O1C-0167 r199 first-GREEN event

- **Boundary:** r0..199 contains 200 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models and no terminal event;
  LIVE/ACK/checkpoint parity passes. The scanner stops physically at
  receipt/ACK/checkpoint attempt199 and reads no r200-or-later payload.
- **First GREEN:** r192..199 is O1C-0167's first predeclared all-guard block:
  K/RP/RD/RW are exactly `1.7622834317378695`/`1.5371040246978602`/
  `2.430599413846654`/`1.0968129413804935`. RP rebounds
  `25.24230312802335%` from r184..191 and crosses 1.5; K, RD and RW also
  pass. K remains `-1.052960208403%` below the retained r168..175 maximum, so
  GREEN arrives by RP rebound, not a new K maximum.
- **Artifact and advance:** [capsule](../scratch/o1c0211_o1c0167_seq199_first_green/O1C0211_O1C0167_SEQ199_FIRST_GREEN_20260723.json)
  is 6,552 bytes with SHA
  `1c3f47bac65ea78494db96b23f10744d5a0f35d523274f0aaff822269bc12ce2`,
  commit `9f3175a`, recorded at `2026-07-23T16:22:10+02:00`. Classification is
  `IMMUTABLE_O1C0167_R199_FIRST_GREEN_BLOCK_EVENT`, but receipt199 remains
  status0 with no core/model. The event is descriptive and authorizes no
  routing, stop/switch or causal-selector claim. O1C-0210 was not used by this
  block. Continue the same PID unchanged to fixed r207 or an earlier
  status10/status20/nonzero-core/key-model event.

## O1C-0212 — immutable O1C-0167 r207 post-first-GREEN fallback

- **Boundary:** r0..207 contains 208 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models and no terminal event;
  LIVE/ACK/checkpoint parity passes. The scanner stops physically at
  receipt/ACK/checkpoint attempt207 and reads no r208-or-later payload.
- **Localized score event:** r200..207 is NOT_GREEN at K/RP/RD/RW
  `1.6978845546541814`/`1.4375931501612194`/`2.3546443682451734`/
  `1.0836087451321574`. K/RP fail while RD/RW pass. Relative to the first
  GREEN at r192..199, K falls `3.6542860202788934%` and RP falls
  `6.47391932736635%`; relative to the retained r168..175 K maximum, K is
  lower by `4.668768050987026%`. The first GREEN is therefore preserved but
  not immediately repeated, and its RP peak is localized to r192..199.
- **Artifact and advance:** [capsule](../scratch/o1c0212_o1c0167_seq207_post_green_fallback/O1C0212_O1C0167_SEQ207_POST_GREEN_FALLBACK_20260723.json)
  is 6,324 bytes with SHA
  `c147bfd72be43ef24c678e953f75e6cf706703c79bc6d2a455f752b7ad55639e`,
  commit `006c639`, recorded at `2026-07-23T16:32:26+02:00`. Classification is
  `IMMUTABLE_O1C0167_R207_POST_FIRST_GREEN_NOT_GREEN_BOUNDARY`; receipt207
  remains status0 with no core/model. This is descriptive only, authorizes no
  process action, and still uses static natural feed—O1C-0210 was not used.
  Continue the same PID unchanged to fixed r223 or an earlier
  status10/status20/nonzero-core/key-model/new-overall-K event.

## O1C-0214 — immutable O1C-0167 r223 second-GREEN/new-K event

- **Boundary:** r0..223 contains 224 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models and no terminal event;
  LIVE/ACK/checkpoint parity passes. The scanner stops physically at
  receipt/ACK/checkpoint attempt223 and reads no r224-or-later payload.
- **Recurrent score regime:** r208..215 is NOT_GREEN at K/RP/RD/RW
  `1.4793032144405938`/`1.2675862677598395`/`2.3144045036000085`/
  `1.157847053398658`, with K/RP failing and RD/RW passing. r216..223 is
  O1C-0167's second GREEN at
  `1.8452405295854866`/`1.6012867594117157`/`2.781424190066079`/
  `1.143708068541117`; all four guards pass and K sets a strict new overall
  maximum, `+3.6048372343324834%` over r168..175. The two GREEN blocks
  r192..199 and r216..223 are separated by two complete NOT_GREEN blocks.
- **Artifact and advance:** [capsule](../scratch/o1c0214_o1c0167_seq223_second_green_kmax/O1C0214_O1C0167_SEQ223_SECOND_GREEN_KMAX_20260723.json)
  is 7,642 bytes with SHA
  `34a6d2b0bc83b74d79ce34a17547ca2fb3a192bf522092a1acaa9464f7c0dabb`,
  commit `7ea440b`, recorded at `2026-07-23T16:52:50+02:00`. Classification is
  `IMMUTABLE_O1C0167_R223_SECOND_GREEN_NEW_K_MAX_EVENT`; receipt223 remains
  status0 with no core/model. Recurrence and the new K maximum are descriptive
  only, authorize no causal/routing/process claim, and still use static natural
  feed—O1C-0210 was not used. Continue the same PID unchanged to fixed r239 or
  an earlier status10/status20/nonzero-core/key-model/new-overall-K event.

## O1C-0213 — arm-private assumption-crossover cold-arm preflight

- **Frozen scientific identity:** the package pins the `{200,18}` M238 query,
  4,096-conflict windows, query limit512, seed0, the proven M240 parent and
  arm-private runtime paths. Natural-order SHA
  `f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e`
  and public-selector SHA
  `878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751`
  contain the same 256-variable set and differ at 255/256 positions.
- **Wire contract:** sequences r0..191 feed natural order; r192+ feed selector
  order through O1C-0210's actual assumption actuator. Every receipt must have
  `assumption_count == query_width`. Source/binary drift, malformed order,
  path aliasing and an absent, stale or bypassed future resource gate fail
  closed; the executor explicitly rejects gate bypass.
- **Validation and no-launch boundary:** 11/11 tests, Ruff, Pyright, compile and
  validate-only execution pass. Science calls, launch authorization, signal,
  GO envelope, PID and runtime outputs are all null/absent. The resource gate
  is intentionally not present in this package and remains mandatory
  immediately before any future launch. Decision is
  `READY_FOR_FUTURE_COLD_ARM_BUT_NO_LAUNCH_RESOURCE_GATE`.
- **Artifact:** immutable
  [capsule](../scratch/o1c0213_assumption_crossover_arm_preflight/O1C0213_ASSUMPTION_CROSSOVER_PREFLIGHT_CAPSULE_20260723T165903+0200.json)
  is 9,046 bytes, SHA
  `942a09883f1bf976d236e4c6cfc3460b19b899924321e1d3f56086542603c0f1`;
  payload SHA
  `5178be77346e6aa8251e1e38a1146decbfa361091245bcf9f975e4399885fcc7`,
  commit `dc1485b`, captured at `2026-07-23T16:59:03+02:00`. This is arm
  readiness only, not a started experiment, causal signal, core, bit, key or
  recovery result. O1C-0167 remains unchanged with resume r239.

## O1C-0215 — immutable O1C-0167 r239 fixed boundary

- **Boundary:** r0..239 contains 240 contiguous status0 receipts and ACKs,
  zero status10/status20/nonempty cores/models and no terminal event in the
  same PID50123; LIVE/ACK/checkpoint parity passes. The bounded scanner stops
  physically at receipt/ACK/checkpoint attempt239 and reads no r240-or-later
  payload.
- **Two-block update:** r224..231 is NOT_GREEN at K/RP/RD/RW
  `1.7901377054380596`/`1.4642063594979413`/`2.7173055424903376`/
  `1.1142533322796657`; K/RD/RW pass and RP alone fails, needing
  `2.444576221778731%`. r232..239 is NOT_GREEN at
  `1.5704154128274683`/`1.1517249048708902`/`2.524350866235212`/
  `1.0857621284354322`; K/RP fail while RD/RW pass. No new GREEN or K
  maximum appears. The retained GREEN blocks remain r192..199/r216..223 and
  the retained best remains r216..223 K `1.8452405295854866`.
- **Validation and artifact:** `make all` passes PyCompile, Ruff, Pyright with
  zero errors, seven tests and byte verification; independent audit also
  passes. Immutable
  [capsule](../scratch/o1c0215_o1c0167_seq239_boundary/O1C0215_O1C0167_SEQ239_BOUNDARY_20260723.json)
  is 7,693 bytes with SHA
  `facf392454a3bdf619c076fa67a796a049f8bee13ec29ca6adf765ef00670168`,
  commit `ca15a49`, recorded at `2026-07-23T17:12:24+02:00`, pinned to ledger
  `ea7f0b5` and O1C-0213 commit `dc1485b`. Classification is
  `IMMUTABLE_O1C0167_R239_FIXED_BOUNDARY_NO_NEW_GREEN_OR_K_MAX_STATUS0`.
  O1C-0167 remains `OPEN`, static-natural and descriptive, with no exact,
  causal or process claim. O1C-0213 remains arm-ready without a resource gate
  or launch.
- **Post-capsule live breadcrumb—not O1C-0215 content:** the subsequently
  observed r240..247 block is fully NOT_GREEN at K/RP/RD/RW
  `1.7150643049488035`/`1.3365126195088841`/`2.8726220971266434`/
  `1.142471492425425`; K/RP fail and RD/RW pass. The live stream currently has
  248 status0 receipts in the same PID with parity PASS and no core/model.
  This unsealed observation changes no immutable claim. Continue unchanged to
  fixed r255 or an earlier status10/status20/nonzero-core/key-model/new-K event.

## O1C-0216 — immutable O1C-0167 r255 fixed boundary

- **Boundary:** r0..255 contains 256 contiguous status0 receipts, ACKs and
  checkpoint attempts in PID50123, with zero status10/status20/nonempty
  cores/models and no terminal event; LIVE/ACK/checkpoint parity passes.
- **Two-block update:** r240..247 is NOT_GREEN at K/RP/RD/RW
  `1.7150643049488035`/`1.3365126195088841`/`2.8726220971266434`/
  `1.142471492425425`; K/RP fail and RD/RW pass. r248..255 is NOT_GREEN at
  `1.4630019989483223`/`1.316669079752057`/`2.7145607272857553`/
  `1.2922399990519438`; K/RP/RW fail and RD passes. The GREEN set remains
  {r192..199, r216..223}, and r216..223 remains the overall K maximum at
  `1.8452405295854866`.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0216_o1c0167_seq255_boundary/O1C0216_O1C0167_SEQ255_BOUNDARY_20260723.json)
  is 7,952 bytes with SHA
  `99f2d3f53d26501b7703d32c7a11ba7cc6117d0075bb0a6305bedfc82734563c`,
  commit `882b104fd18eaa1f4282f5cf0a532c6a99b8d4ac`, recorded at
  `2026-07-23T17:34:19+02:00`. Classification is
  `IMMUTABLE_O1C0167_R255_FIXED_BOUNDARY_NO_NEW_GREEN_OR_K_MAX_STATUS0`.
  The ladder remains `OPEN` and static-natural; the score is descriptive only.
  Continue unchanged to r271 or an earlier
  status10/status20/nonzero-core/key-model/new-overall-K event.

## O1C-0217 — consecutive new overall K maxima through r271

- **Progress event:** r256..263 sets a strict new overall K maximum at
  K/RP/RD/RW
  `1.895505904368527`/`1.4335113201722323`/`2.8451383150941973`/
  `1.0654353791482074`, `+2.724055426764993%` over the former r223 maximum.
  r264..271 immediately raises it again to
  `1.912228574514555`/`1.4953425930030144`/`2.6868897874703235`/
  `1.0482273202301429`, `+0.8822272780838025%` over r263 and
  `+3.6303150648938187%` over r223. Both blocks pass K/RD/RW and fail only
  RP; the latest RP needs just `0.311460866478249%` relative increase to
  reach its guard.
- **Boundary:** r0..271 contains 272 contiguous status0 receipts, ACKs and
  checkpoint attempts in the same PID50123. LIVE/ACK/checkpoint-projection
  parity passes; there is no status10/status20/core/model/terminal event. The
  GREEN set remains {r192..199, r216..223}; the consecutive maxima are
  descriptive score progress, not an exact, key, causal or process claim.
- **Bounded provenance:** bounded LIVE/ACK evidence and stable checkpoint
  projections are pinned at r263 and r271. The mutable physical checkpoint
  prefixes at those boundaries were not retained before the next atomic
  replacement and are explicitly not claimed as exact captures.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0217_o1c0167_seq271_consecutive_kmax/O1C0217_O1C0167_SEQ271_CONSECUTIVE_KMAX_20260723.json)
  is 9,532 bytes with SHA
  `0c0e22f5771b6515c97442649b465efc8c32f5178892f156ac0f2318e72fff9b`,
  commit `960e4bd`, recorded at `2026-07-23T17:58:00+02:00`.
  Classification is
  `IMMUTABLE_O1C0167_R271_CONSECUTIVE_NEW_K_MAX_EVENT`. O1C-0167 remains
  `OPEN`, unchanged and static-natural. Continue the same PID to fixed r287 or
  an earlier status10/status20/nonzero-core/key-model/new-overall-K event.
  O1C-0213 remains arm-ready, resource-gated and unlaunched.

## O1C-0218 — third GREEN and new overall K maximum through r287

- **Strongest current score milestone:** r272..279 is RP-only NOT_GREEN at
  K/RP/RD/RW
  `1.8458898619500057`/`1.305296046260182`/`2.910857599803914`/
  `1.0559885440544123`. r280..287 then passes all four guards at
  `1.992082391218552`/`1.5902824962534021`/`2.805212382857744`/
  `1.0602608281267443`. It is O1C-0167's third GREEN and a strict new overall
  K maximum: `+4.175955624147543%` over r271 and `+7.957871035168074%` over
  r223, with RP `+6.018833083560141%` above its threshold relatively. The
  GREEN set is now exactly {r192..199, r216..223, r280..287}.
- **Boundary and provenance:** r0..287 contains 288 contiguous status0
  receipts, ACKs and checkpoint attempts in PID50123, active generation0,
  parity PASS and no status10/status20/core/model/terminal. The exact physical
  checkpoint prefix is retained at 518,830 bytes / SHA `363042a2…` against
  outer `attempt_count=288`, stage `receipt_ACKed`; the stable projection is
  518,778 bytes / SHA `6fff71a4…`.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0218_o1c0167_seq287_third_green_kmax/O1C0218_O1C0167_SEQ287_THIRD_GREEN_KMAX_20260723.json)
  is 9,164 bytes with SHA
  `8892d3ea59a6cdbedc067c32fa6113c3b11ea67c0859c76a62dfd2086dc07e66`,
  commit `6c1b777`, recorded at `2026-07-23T18:16:51+02:00`.
  Classification is `IMMUTABLE_O1C0167_R287_THIRD_GREEN_NEW_K_MAX_EVENT`.
  O1C-0167 remains `OPEN`, unchanged and static-natural; the score milestone
  is descriptive and supplies no exact/core/key/causal/route/process claim.
  Continue to fixed r303, scoring r288..295/r296..303, or stop earlier only on
  a true/new-K event. O1C-0213 remains resource-gated and unlaunched.

## O1C-0219 — fourth GREEN and new overall K maximum through r303

- **Strongest current score milestone:** r288..295 is RP-only NOT_GREEN at
  K/RP/RD/RW
  `1.8011629555189053`/`1.3957821549295621`/`2.8073559038032148`/
  `1.0990173573872455`. r296..303 then passes all four guards at
  `2.0932770160657035`/`1.6345533045165377`/`2.6807376999460852`/
  `0.9935036379259442`. It is the fourth GREEN and a strict new overall K
  maximum: `+5.0798413405607645%` over r287 and `+13.44195959840182%` over
  r223. RP is `+8.970220301102513%` above threshold relatively and RW is below
  unity. The last four blocks alternate NOT_GREEN/GREEN/NOT_GREEN/GREEN, with
  successive GREEN maxima. GREEN set is exactly
  {r192..199, r216..223, r280..287, r296..303}.
- **Boundary and provenance:** r0..303 contains 304 contiguous status0
  receipts, ACKs and checkpoint attempts in PID50123/generation0, full parity
  PASS and no status10/status20/core/model/terminal. Stable projection is
  547,674 bytes / SHA `d5868059…`. The root read-only boundary poller captured
  the exact 547,726-byte physical prefix / SHA `8c87f125…` at outer
  `attempt_count=304`, stage `receipt_ACKed`, with raw-prefix match; the
  independent monitor missed only its separate raw capture, not public
  mathematics or parity.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0219_o1c0167_seq303_fourth_green_kmax/O1C0219_O1C0167_SEQ303_FOURTH_GREEN_KMAX_20260723.json)
  is 9,004 bytes with SHA
  `bd569513d8d108c1d43580bec72074562faaba44e5ad33c85be692f304a5f2a2`,
  commit `f14e768a422840528bdd1b68347b51de5aa2fbce`, recorded at
  `2026-07-23T18:37:11+02:00`. Classification is
  `IMMUTABLE_O1C0167_R303_FOURTH_GREEN_NEW_K_MAX_EVENT`. O1C-0167 remains
  `OPEN`, unchanged and static-natural; this is descriptive score progress,
  not an exact/core/key/causal/route/process claim. Continue to fixed r319,
  scoring r304..311/r312..319, or stop earlier only on a true/new-K event.
  O1C-0213 remains resource-gated and unlaunched.

## O1C-0220 — fifth GREEN and new overall K maximum through r319

- **Strongest current score milestone:** r304..311 is RP-only NOT_GREEN at
  K/RP/RD/RW
  `1.8117773430368234`/`1.2380438596695615`/`2.9127561441241334`/
  `1.0481302479166885`. r312..319 then passes all four guards at
  `2.1309093524400176`/`1.5059736260670447`/`3.079752950925651`/
  `1.010652018257881`. It is the fifth GREEN and a strict new overall K
  maximum: `+1.7977714409268097%` over r303, `+6.96893671835257%` over r287,
  `+15.481386750089609%` over r223 and `+20.9175161079866%` over the first
  GREEN. The last six blocks r272..319 alternate NOT_GREEN/GREEN; all three
  GREENs therein are successive overall maxima. GREEN set is exactly
  {r192..199, r216..223, r280..287, r296..303, r312..319}.
- **Boundary and provenance:** r0..319 contains 320 contiguous status0
  receipts, ACKs and checkpoint attempts in PID50123/generation0, full
  320/320/320 parity PASS and no status10/status20/core/model/terminal. LIVE
  prefix is 498,385 bytes / SHA `8489008b…`; ACK prefix is 205,860 bytes /
  `87a90b0f…`. Exact physical prefix is 576,621 bytes / `08f0cf6d…`, stable
  projection 576,569 bytes / `61065a62…`, and the independent exact full
  checkpoint is 580,972 bytes / `b91b964f…`.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0220_o1c0167_seq319_fifth_green_kmax/O1C0220_O1C0167_SEQ319_FIFTH_GREEN_KMAX_20260723.json)
  is 9,508 bytes with SHA
  `40a6953524895d17dae5ffdb5757ac1933c07437b6fb172b36e04cc348b8834d`,
  commit `7fccc89806d341ac4321e02a48c15ca96aa0014e`, recorded at
  `2026-07-23T18:55:50+02:00`. Classification is
  `IMMUTABLE_O1C0167_R319_FIFTH_GREEN_NEW_K_MAX_EVENT`. O1C-0167 remains
  `OPEN`, unchanged and static-natural. This is descriptive score progress,
  not exact M238/core/key/bit recovery, causality, routing or process authority.
  Never touch PID50123; continue observation at fixed r335, scoring
  r320..327/r328..335, or stop earlier only on a true/new-K event. O1C-0213
  remains resource-gated and unlaunched.

## O1C-0221 — first consecutive Double-GREEN boundary through r335

- **Strongest current pattern milestone:** r320..327 is canonical GREEN at
  K/RP/RD/RW
  `1.9328207259880756`/`1.5017410832434785`/`2.92753641788518`/
  `1.0848185681863705`, with all four guards true. It is O1C-0167's sixth
  GREEN and joins r312..319 to form this identity's first adjacent, disjoint
  all-guard Double-GREEN pair—the first realized O1C-0169 double-block motif.
  r328..335 is then `STRUCTURAL_GREEN_COST_CONTENDED`, not a simple negative:
  K/RP/RD/RW
  `1.6705207157480486`/`1.5265922472445232`/`2.680267436249733`/
  `1.210873363052618`, guards false/true/true/true, making it the third
  consecutive structurally strong tail block. The earlier perfect
  NOT_GREEN/GREEN alternation ends positively through consecutive GREEN.
  GREEN set is exactly {r192..199, r216..223, r280..287, r296..303,
  r312..319, r320..327}. The overall K maximum remains O1C-0220's r312..319
  value `2.1309093524400176`.
- **Boundary and provenance:** r0..335 contains 336 contiguous status0
  receipts, ACKs and checkpoint attempts in PID50123/generation0, full parity
  PASS and no status10/status20/core/model/terminal. LIVE is 523,301 bytes /
  337 lines / SHA `24844ba5…`; ACK is 216,164 bytes / 336 lines /
  `1609a01e…`. Receipt335 is 1,557 bytes / `9b8c4357…`, generation2033;
  ACK335 is 644 bytes / `604761d7…`, generation2034. Captured raw checkpoint
  prefix is 605,538 bytes / `92cddfba…`; reproducible projection is 605,486
  bytes / `156d0402…`; full checkpoint is 609,889 bytes / `0bdde0ed…`.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0221_o1c0167_seq335_first_double_green/O1C0221_O1C0167_SEQ335_FIRST_DOUBLE_GREEN_20260723.json)
  is 10,418 bytes with SHA
  `7f28e6c026b26b633b0228678500416ac278381ed81f1bcfd83374705b33b472`,
  commit `280d3c571fe0d0dbb5b100042cc2a70599ed57d6`, recorded at
  `2026-07-23T19:24:07+02:00`. Classification is
  `IMMUTABLE_O1C0167_R335_FIRST_CONSECUTIVE_DOUBLE_GREEN_FIXED_BOUNDARY`.
  O1C-0167 remains `OPEN`, unchanged and static-natural. The pattern is
  descriptive only: no exact M238/core/key/bit recovery, causal, predictive,
  routing, stop/switch or process authority follows. Never touch PID50123;
  continue observation at fixed r351, scoring r336..343/r344..351 against
  retained K threshold `2.1309093524400176`. O1C-0213 remains sealed,
  resource-gated and unlaunched; no concurrent science.

## O1C-0222 — seventh GREEN and third-highest K through r351

- **Positive frontier:** r336..343 is canonical NOT_GREEN at K/RP/RD/RW
  `1.7425666882135793`/`1.4573930713403767`/`2.887127703839997`/
  `1.1771503598065878`, guards false/false/true/true and
  `structural_green=false`. r344..351 returns to canonical GREEN at
  `2.0015658535424765`/`1.5007390945898713`/`3.141149242567025`/
  `1.0847433596465081`, all guards true. It is O1C-0167's seventh GREEN and
  the aligned third-highest K through r351, behind r312..319 and r296..303
  while exceeding r280..287. It is not a new maximum: O1C-0220 retains
  `2.1309093524400176`, and O1C-0221 retains the first-Double-GREEN milestone.
  Canonical 44-block history is 7 GREEN / 1
  `STRUCTURAL_GREEN_COST_CONTENDED` / 36 NOT_GREEN; GREEN set is exactly
  {r192..199, r216..223, r280..287, r296..303, r312..319, r320..327,
  r344..351}.
- **Boundary and provenance:** r0..351 contains 352 contiguous status0
  receipts, ACKs and checkpoint attempts in PID50123/generation0, full parity
  PASS and no status10/status20/core/model/terminal. LIVE is 548,214 bytes /
  353 lines / SHA `962a02f0…`; ACK is 226,468 bytes / 352 lines /
  `b6ae92f4…`. Receipt351 is 1,557 bytes / `147312af…`, generation2049;
  ACK351 is 644 bytes / `7ef68b34…`, generation2050. Physical checkpoint is
  634,446 bytes / `53ffda6b…`; projection is 634,394 bytes / `9d3f8860…`;
  full checkpoint is 638,795 bytes / `fc6adefa…`.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0222_o1c0167_seq351_seventh_green/O1C0222_O1C0167_SEQ351_SEVENTH_GREEN_20260723.json)
  is 11,033 bytes with SHA
  `5d2f38f90a76101b1b0b1b8ac190c9181e8e31c67310b9c27b63a2476d33b20a`,
  commit `6f236e13de08d1f0def0061e4c8c41b451070980`, recorded at
  `2026-07-23T19:42:19+02:00`. Classification is
  `IMMUTABLE_O1C0167_R351_SEVENTH_GREEN_THIRD_HIGHEST_K_FIXED_BOUNDARY`.
  O1C-0167 remains `OPEN`, unchanged and static-natural. The frontier remains
  descriptive only: no exact M238/core/key/bit recovery, causal, predictive,
  routing, stop/switch or process authority follows. Never touch PID50123;
  continue observation at fixed r367, scoring r352..359/r360..367 against
  retained K threshold `2.1309093524400176`. O1C-0213 remains sealed,
  resource-gated and unlaunched; no concurrent science.

## O1C-0223 — first Triple-GREEN and top-five K cluster through r367

- **Strongest unique pattern milestone:** r352..359 is canonical GREEN at
  K/RP/RD/RW
  `2.0469069449972457`/`1.552253977855827`/`3.056081378431899`/
  `1.064059095778259`, all guards true: eighth GREEN and aligned K rank #3.
  r360..367 is also canonical GREEN at
  `2.0127747534300044`/`1.5632137950146405`/`2.81983007887725`/
  `1.0430988881967158`, all guards true: ninth GREEN and aligned K rank #4.
  Together with r344..351, now rank #5, these form O1C-0167's first three
  consecutive disjoint all-guard GREEN blocks and two overlapping
  Double-GREEN pairs. O1C-0221's historical first Double-GREEN at r312..327
  remains true. O1C-0220 retains overall K maximum
  `2.1309093524400176`; r296..303 remains second.
- **Concentration and boundary:** canonical 46-block history is 9 GREEN / 1
  `STRUCTURAL_GREEN_COST_CONTENDED` / 36 NOT_GREEN. The fixed-threshold tail
  r280..367 contains 7 GREEN / 1 structural / 3 NOT_GREEN across 11 blocks,
  versus 2 GREEN / 0 structural / 33 NOT_GREEN across prior r0..279. This is
  descriptive concentration, not an inferential p-value claim. r0..367
  contains 368 contiguous status0 receipts, ACKs and checkpoint attempts in
  PID50123/generation0, full parity PASS and no
  status10/status20/core/model/terminal.
- **Provenance:** LIVE is 573,126 bytes / 369 lines / SHA `bd99dba4…`; ACK is
  236,772 bytes / 368 lines / `d3790f4b…`. Receipt367 is 1,557 bytes /
  `9f72c13b…`, generation2065; ACK367 is 644 bytes / `188be6a6…`,
  generation2066. Physical checkpoint is 663,349 bytes / `8665e856…`;
  projection is 663,297 bytes / `b0ca85d4…`; full checkpoint is 667,699 bytes
  / `548230e4…`.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0223_o1c0167_seq367_first_triple_green/O1C0223_O1C0167_SEQ367_FIRST_TRIPLE_GREEN_20260723.json)
  is 12,639 bytes with SHA
  `b242bc1f35b766c7ebb0cece63750b26611f5cba2de04694ee55533f2a572ef8`,
  commit `0847a67f006f35f3ef2d54ca7ca00c46a3e20b11`, recorded at
  `2026-07-23T20:05:30+02:00`. Classification is
  `IMMUTABLE_O1C0167_R367_FIRST_TRIPLE_GREEN_TOP5_CLUSTER_FIXED_BOUNDARY`.
  O1C-0167 remains `OPEN`, unchanged and static-natural. This is descriptive
  triple-GREEN/top-five clustering only: no new maximum, exact
  M238/core/key/bit recovery, causal, predictive, routing, stop/switch or
  process authority follows. Never touch PID50123; continue observation at
  fixed r383, scoring r368..375/r376..383 against retained K threshold
  `2.1309093524400176`. O1C-0213 remains sealed, resource-gated and
  unlaunched; no concurrent science.

## O1C-0224 — first five consecutive all-guard GREEN blocks through r383

- **Major motif extension:** r368..375 is canonical GREEN at K/RP/RD/RW
  `2.0097442045457057`/`1.5403636763206991`/`3.3082136310323373`/
  `1.1232272286701990`; r376..383 is canonical GREEN at
  `1.8687839414354510`/`1.5384140062187115`/`3.1532979469187565`/
  `1.1785825945480384`. All guards pass in both blocks. Together with
  r344..367, O1C-0167 now has its first five consecutive disjoint all-guard
  GREEN blocks across r344..383. Canonical history is 11 GREEN / 1
  `STRUCTURAL_GREEN_COST_CONTENDED` / 36 NOT_GREEN. O1C-0220 retains overall
  K maximum `2.1309093524400176`.
- **Boundary and provenance:** r0..383 contains 384 contiguous status0
  receipts, ACKs and checkpoint attempts in PID50123/generation0, full
  384/384/384 parity PASS and no status10/status20/core/model/terminal.
  Physical checkpoint is 692,260 bytes / SHA `d7bd1ea…`; projection is
  692,208 bytes / `cc50f39…`; full capture is 696,610 bytes / `8f9b2a…`.
- **Artifact and advance:** immutable
  [capsule](../scratch/o1c0224_o1c0167_seq383_five_green/O1C0224_O1C0167_SEQ383_FIVE_GREEN_20260723.json)
  is 14,151 bytes with SHA
  `91ee2d815286a6b322bd59db40f8c2c956b76e8f428a63e2339381cbc466b5c5`,
  commit `65124dc`, recorded at `2026-07-23T20:29:08+02:00`.
  Classification is
  `IMMUTABLE_O1C0167_R383_FIRST_FIVE_CONSECUTIVE_DISJOINT_ALL_GUARD_GREEN_FIXED_BOUNDARY`.
  O1C-0167 remains `OPEN` and untouched. This five-GREEN motif is descriptive
  only and authorizes no exact, causal, routing, stop/switch or process action.
  Never touch PID50123; continue observation at fixed r399 against retained K
  threshold `2.1309093524400176`.

## O1C-0213 v2 — isolated parallel crossover arm is LIVE/OPEN

- **Prelaunch repair:** the v1 outer launch found a footer-contract defect
  before any scientific call. It created no native PID, runtime, query or
  scientific page; the retired gate is archived at commit `c79b31b`. The
  minimal v2 adds a real zero-query native footer test, inherits `nice 10`,
  freezes a one-thread CPU-only environment, and enforces a 20% free-memory
  floor checked every eight queries. All 14/14 tests pass.
- **Sealed v2 package and gate:** immutable
  [v2 capsule](../scratch/o1c0213_assumption_crossover_arm_preflight/O1C0213_ASSUMPTION_CROSSOVER_PARALLEL_PREFLIGHT_CAPSULE_20260723T203250+0200.json)
  is 9,194 bytes / SHA
  `8d2fa6895b15ac3c084724ce7adf517e1da2738094f14592640b590ee1d2fc79`;
  payload SHA is `74980069…`, capsule commit `eb67423`. The separately sealed
  launch gate is `04f873f0…`, commit `924a4f9`.
- **Live boundary:** exactly one isolated arm is live: controller PID15998 and
  native PID16108, both `nice 10`, one solver thread, no GPU/MPS/Metal and
  about 318 MiB RSS at launch. r0 uses natural order `f6953e92…`, supplies all
  238 assumptions, returns status0 and no core/model. Its 30 scientific fields
  match O1C-0167 r0 after excluding PID/schema/selector metadata/wall time.
  O1C-0167 remains untouched and independent.
- **Current decision:** O1C-0213 is `LIVE/OPEN`, not proven causal efficacy.
  Next natural checks are r191 natural-prefix integrity, r192 actual
  `878a978f…` selector actuation, and r199 causal readout. Do not launch any
  concurrent science.

## O1C-0225 through O1C-0228 — recurring GREEN regimes and a new K maximum through r447

- **O1C-0225, fixed r399:** r384..391 is the twelfth GREEN and extends
  r344..391 to O1C-0167's first six consecutive disjoint all-guard GREEN
  blocks. r392..399 then fixes the right edge as RP-only NOT_GREEN:
  K `1.8231958997299935`, RP `1.4727993997026183`, with K/RD/RW still
  passing. The 400-receipt boundary remains all status0 with no core/model.
  Immutable
  [capsule](../scratch/o1c0225_o1c0167_seq399_six_green_edge/O1C0225_O1C0167_SEQ399_SIX_GREEN_EDGE_20260723.json)
  is 14,495 bytes / SHA
  `d6ebebfe4a20039baec5495aa85c987fe507fa88e4bc626f007f0518b963b26c`,
  commit `6a412a9`, recorded `2026-07-23T20:51:34+02:00`.
- **O1C-0226, fixed r415:** the isolated edge is followed by a new
  Double-GREEN at r400..407/r408..415. The second block reaches K
  `2.099106355224986`, then the second-highest aligned K behind the retained
  `2.1309093524400176`; it is not yet a new maximum. Immutable
  [capsule](../scratch/o1c0226_o1c0167_seq415_double_green/O1C0226_O1C0167_SEQ415_DOUBLE_GREEN_20260723.json)
  is 14,474 bytes / SHA
  `de1e70bee1000a8f286012ce29fd89af4823ac68a4597557f6c2e882e8be7049`,
  commit `add5fb9`, recorded `2026-07-23T21:18:44+02:00`.
- **O1C-0227, fixed r431:** r416..423/r424..431 also pass all four guards,
  extending r400..431 into O1C-0167's second consecutive four-GREEN sequence.
  r424..431 reaches K `2.0724052307485636`; the prior overall maximum still
  holds. Immutable
  [capsule](../scratch/o1c0227_o1c0167_seq431_four_green/O1C0227_O1C0167_SEQ431_FOUR_GREEN_20260723.json)
  is 14,533 bytes / SHA
  `7d2f336c86d629b30c6f417080c34fb596490341623de9d9835eaa475c098711`,
  commit `0603718`, recorded `2026-07-23T21:41:04+02:00`.
- **O1C-0228, fixed r447:** r432..439 ends that four-GREEN sequence solely
  on RP, at K/RP `1.7979798481848432`/`1.4832987096649812`. Its immediate
  successor r440..447 is GREEN and sets a strict new overall K maximum
  `2.135275792738182`, an absolute gain `0.00436644029816424` and relative
  gain `0.204909715805801%` over r312..319. At CP448 the canonical history is
  17 GREEN / 1 `STRUCTURAL_GREEN_COST_CONTENDED` / 38 NOT_GREEN. All
  448 receipts, ACKs and checkpoint attempts pass parity, all are status0, and
  PID50123/generation0 has no core/model/terminal. Immutable
  [capsule](../scratch/o1c0228_o1c0167_seq447_new_kmax/O1C0228_O1C0167_SEQ447_NEW_KMAX_20260723.json)
  is 14,675 bytes / SHA
  `11e503633610add505619c5800cedfe9d2d85f3c813db39b39105e14a296d919`,
  commit `c19b390`, recorded `2026-07-23T22:03:42+02:00`.
- **Narrow decision and advance:** recurring GREEN motifs and the new
  descriptive K maximum are `PROVEN` under the frozen score only. They imply
  no causal routing advantage, M238/core or key/bit recovery, and authorize no
  process action. O1C-0167 remains `LIVE/OPEN`; leave it untouched and observe
  next at fixed r463 or an earlier terminal/true event, continuing to its
  natural 512-window budget. O1C-0213 remains the isolated `LIVE/OPEN`
  natural-prefix arm; observe only r191/r192/r199 and launch no concurrent
  science.

## O1C-0229 through O1C-0231 — O1C-0167 naturally completes 512×status0

- **O1C-0229, fixed r463:** r448..455 is
  `STRUCTURAL_GREEN_COST_CONTENDED`, passing K/RP/RD and missing only RW.
  r456..463 immediately returns GREEN and sets the retained strict overall K
  maximum `2.1388214351741381`, `+0.166050795312467%` over r440..447. The
  immutable
  [capsule](../scratch/o1c0229_o1c0167_seq463_new_kmax/O1C0229_O1C0167_SEQ463_NEW_KMAX_20260723.json)
  is 14,797 bytes / SHA
  `aeefca376205883d40c7db7a7c9161ba0d5a18a18401f467965207b48afcb6ee`,
  commit `02f940ac3ac97dc2ae78b090b86636e7545eb17a`, recorded
  `2026-07-23T22:29:33+02:00`.
- **O1C-0230, fixed r479:** r464..471 is RP-only NOT_GREEN at K
  `1.9268828675524652`; r472..479 immediately rebounds to GREEN at K
  `2.088235827853072`, below the retained r463 maximum. The immutable
  [capsule](../scratch/o1c0230_o1c0167_seq479_tail_rebound/O1C0230_O1C0167_SEQ479_TAIL_REBOUND_20260723.json)
  is 14,933 bytes / SHA
  `350a4b950fed5788cbdbb2432bc6f9635844e4000b1f1975e887e4b81c3e7b3a`,
  commit `02b92dfbe3e93f44b20f8f035f7d0808a3124f50`, recorded
  `2026-07-23T22:50:49+02:00`.
- **Natural terminal:** the remaining complete blocks are r480..487 RP-only
  NOT_GREEN, r488..495 GREEN, r496..503 GREEN and r504..511 RP-only
  NOT_GREEN. Final canonical history is 21 GREEN / 2
  `STRUCTURAL_GREEN_COST_CONTENDED` / 41 NOT_GREEN; r456..463 retains K
  maximum `2.1388214351741381`.
- **Exact terminal contract:** commands, receipts, ACKs, checkpoint attempts
  and result agree at 512/512/512 with parity PASS. Every receipt is status0;
  there is no status10/status20, nonempty core, model, key, bit or recovery.
  The process exits gracefully as `attempt_limit_512_status0`, final
  width240/generation0. Aggregate conflicts/decisions/propagations are
  `2,097,529`/`3,433,245`/`209,171,842,827`; native query wall is
  `39,488,460,893` µs, total wall `39,494,766,780` µs and controller-observed
  peak RSS `666,976,256` bytes.
- **Sealed process state:** historical controller49928/native50123 were both
  naturally reaped before the one-time seal; the run lock is absent, stderr is
  empty, and the capsule/frozen copies are mode `0444`. No replay or process
  action created the result.
- **Terminal artifact:** self-contained
  [O1C-0231 capsule](../scratch/o1c0231_o1c0167_terminal_capsule/O1C0231_O1C0167_TERMINAL_CAPSULE_20260723.json)
  is 24,124 bytes / SHA
  `2b7b6e0f341544779c88dd8f4d4c8a59b08bc2bfa73fe86ac416fc35cfb1fc85`;
  generator SHA is
  `75625a9034c55d25442e3decef2618719e7e39fcf7a1369a5bd9b8fe6a25f4f1`.
  Deterministic regeneration and all 29 tests pass; commit
  `6f72ba9b1c070a7ca661919c2858713390b1029c`, recorded
  `2026-07-23T23:32:05+02:00`. Classification is
  `IMMUTABLE_ZERO_SCIENCE_O1C0167_NATURAL_512_STATUS0_TERMINAL`.
- **Ledger decision:** the exact `{200,18}` M238 rung is locally
  `UNKNOWN-AT-NATURAL-BUDGET`, naturally completed and must never restart.
  The descriptive compounding trajectory and motifs remain supported and
  immutable; no exact M238/core/key/bit recovery occurred. This changes none
  of the M242, M240 or resident-compounding `PROVEN` entries. O1C-0213 is now
  the only live science arm; observe only its fixed r191/r192/r199 boundaries
  and launch no new arm.

## O1C-0232 — exact first-block causal assumption-order improvement and r223 persistence

- **Matched cold control:** the independent O1C-0213 treatment and committed
  O1C-0167 natural control have the same CNF, candidate, injected parent
  clause, M238 query mask/width, 238 selected variables, candidate-derived
  polarities, conflict/query budgets and seed. Across r0..191, the exact
  natural-control gate passes 3,840/3,840 compared fields with no mismatch;
  command/receipt/ACK parity is 192/192/192.
- **Actual intervention at r192:** all 12 predeclared checks pass across the
  live receipt, checkpoint attempt and controller ingest. Selector order SHA
  `878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751`
  actually reaches `solver.assume()`. The selected variable set, polarities,
  query, counts, budgets and resident state remain fixed; only assumption call
  order changes, with no restart at crossover.
- **Predeclared primary r192..199:** treatment and matched natural control
  both use exactly `32,774` conflicts and both score GREEN. Decisions change
  `50,632→33,719` (`-33.4038%`), propagations
  `3,581,933,282→3,665,605,496` (`+2.3360%`) and K
  `1.7622834317378695→2.4832030055288343` (`+40.9083%`). Wall changes
  `678,220,670→606,915,063` µs (`-10.5136%`) but is explicitly descriptive
  and load-sensitive. The narrow structural classification is
  `PROSPECTIVE_FIRST_BLOCK_CAUSAL_ASSUMPTION_ORDER_IMPROVEMENT` for this exact
  matched block.
- **Prospective persistence through r223:** r192..199/r200..207/r208..215/
  r216..223 are four consecutive treatment GREEN blocks; the corresponding
  natural control is GREEN/NOT_GREEN/NOT_GREEN/GREEN. Cumulative r192..223
  C/D/P is treatment `131,090/146,900/15,039,188,881` versus control
  `131,098/202,797/13,560,411,293`: decisions `-27.5630%`, propagations
  `+10.9051%`; wall `-3.6987%` remains descriptive. This extension is
  `PROSPECTIVE_R223_CAUSAL_ASSUMPTION_ORDER_PERSISTENCE` only: it neither
  replaces/reselects the primary endpoint nor supplies a second primary
  endpoint or generalization test.
- **Artifact and validation:** the immutable
  [capsule](../scratch/o1c0232_o1c0213_r199_causal_actuation/O1C0232_O1C0213_R223_CAUSAL_PERSISTENCE_20260724.json)
  is 62,123 bytes / SHA
  `5ea56ddf0b075d316f3738a144aff8417059484ca98061e9f87d40f81aa6e0cd`;
  generator SHA is
  `5e89c763923fd9186ad0e3a4691de986a7bf9ce594df651b173128ed77626814`.
  All 27 tests pass; all 26 frozen evidence files and the capsule are mode
  `0444`; commit is `a61a1f6b5519b16fd4c31854623ac0cf28916666`.
- **Claim boundary:** structural C/D/P causality is supported only for the
  exact predeclared r192..199 matched block. There is no core, model, key, bit,
  recovery, second-primary or broader assumption-order generalization claim.
  Capsule construction performed zero new scientific/solver calls and did not
  start, stop, signal, inspect or modify the live process.
- **Post-seal live observation, not O1C-0232 evidence:** r224..231 and
  r232..239 are also treatment GREEN while both corresponding control blocks
  are NOT_GREEN, extending treatment to six consecutive GREEN blocks.
  Cumulative r192..239 decisions/propagations/wall differ by
  `-23.1581%`/`+13.3049%`/`-0.2083%`; wall remains descriptive. These blocks
  are unsealed and must not be folded into O1C-0232. O1C-0213 remains the sole
  live science arm under the identical 512-window budget: no restart, signal,
  alteration or new arm; next fixed observation is r255/terminal. O1C-0167
  remains terminal `UNKNOWN-AT-NATURAL-BUDGET`, and all prior `PROVEN` entries
  remain unchanged.

## O1C-0233..0235 — fixed-order causal arm reaches natural terminal

- **Run identity:** the same isolated O1C-0213 controller/native pair
  PID15998/16108 continued without signal, restart or mutation from the
  predeclared r192 crossover through r511. All 320 post-crossover receipts used
  selector SHA `878a978f…` in `solver.assume()`; r0..191 remained the exact
  natural prefix.
- **Fixed boundaries:** O1C-0233 seals r255 at treatment/control GREEN census
  `8/8` versus `2/8`. O1C-0234 seals r319 at `13/16` versus `5/16`. O1C-0235
  seals the natural terminal at treatment 31 GREEN / 9 NOT_GREEN versus control
  21 GREEN / 2 SGCC / 17 NOT_GREEN.
- **Terminal arithmetic:** cumulative r192..511 treatment/control conflicts
  `1,310,926/1,310,947`; decisions `1,760,609/1,721,605`
  (`+39,004`, `+2.26556%`); propagations
  `144,943,225,629/138,061,978,442` (`+6,881,247,187`, `+4.98417%`).
  Wall `-4.76502%` is descriptive/load-sensitive. The treatment K maximum
  remains the predeclared r192..199 block at `2.4832030055288343`.
- **Terminal lifecycle:** exact semantic 512/512/512/512/512 parity, all
  status0, zero status10/status20/core/model/adoption/public verification.
  Native16108 and controller15998 exited naturally with code zero; stderr and
  lock are absent/empty as required. Neither process may restart.
- **Interpretation:** O1C-0232's exact first-block causal improvement remains
  supported, and the frozen order produces a durable within-run structural
  regime-density difference. Its early decision reduction does not persist to
  the full horizon and it produces no exact core or recovery. This is a precise
  mechanism boundary, not a global negative result.
- **Artifacts:** r255 `cc044f10…`/commit `03af3e1`; r319
  `d3733fe2…`/commit `ab978d2`; terminal capsule 102,373 B,
  `7e3f07195b744c22b4b3357d0e1e40555cf68fa59c05063d5844ea65678d8784`,
  commit `2269bd1`.
- **Next:** do not replay the static selector as new science. Reuse the already
  proven native per-query order reload and change only the arm-private policy so
  receipt-derived O1 state can atomically publish a new valid permutation
  between ACK and the next command.

## O1C-0236/O1C-0237 — preserve the adaptive science, replace only its host

- **O1C-0236 outcome:** the adaptive engine completed r0..128 with exact
  pre-adaptive O1C-0213 parity, 129 status0 receipts and no core/model. Its
  Codex-PTY controller PID90496 was then externally hard-terminated after
  issuing r129; native PID90514 subsequently exited on `Broken pipe`. No Python
  traceback, policy error, resource breach or scientific terminal occurred.
  Classification is narrowly `IMPLEMENTATION-DEFECT`. Prefix analysis SHA is
  `c06a60ff…`, abort capsule SHA `783d831e…`, commit `c2813b2`; the archived
  runtime is immutable and may not resume.
- **Identical retry:** O1C-0237 changes only the process host. The sealed native
  binary, CNF, M238 query, candidate variables/polarities, seed, 4,096-conflict
  windows, 512-query schedule and bounded adaptive policy are unchanged.
  Preflight capsule SHA is `6ff8fa98…`; resource gate SHA `5311d1e6…`.
- **Durable launch:** at `2026-07-24T11:22:44+02:00`, a per-user LaunchAgent
  started controller/native PID48746/48792 with PPID1/48746, Nice10, one solver
  thread and no GPU. Launchd reports `runs = 1` and properties
  `launch only once`; the plist also fixes `KeepAlive=false`. Protected
  PID39826 remained read-only. Commits `7136aec`, `2d86198`, `28a1077`.
- **Live boundary:** r0 completed status0 with exact deterministic control
  parity; r1 is pending. This is an ordinary receipt, not a result. Next
  interpretation is fixed at r7, then r63/r127/r191/r199 and the causal
  ACK-r199→native-r200 actuation boundary.

## O1C-0237 r63 — exact pre-adaptive parity boundary

- **Recorded:** 2026-07-24T14:22:28+02:00
- **Boundary:** The launchd-hosted retry completed r0..63 with 64 durable
  receipts and 64 durable ACKs; r64 was issued naturally without intervention.
- **Exact matched control:** All 40 committed deterministic parity fields equal
  O1C-0213 for every receipt: 2,560/2,560 exact equalities, zero mismatches,
  candidate/control prefix projection SHA
  `8c33bd2447e55beccff57583a93847e168a5400e7b59aa6d693211070aa48d31`.
- **Endpoint:** 64×status0 at width238, no status10/status20/core/model,
  nonterminal. Cumulative r63 telemetry is 262,186 conflicts, 777,154 decisions
  and 23,093,663,552 propagations.
- **Durability/isolation:** ACK r63→r64 has the complete fsync chain and selector
  generation1762; snapshot mode copied only checkpoint-bound complete lines,
  excluded no complete receipt/ACK, sent no process signal, wrote no runtime
  file and read no target/reveal. Controller/native PID48746/48792 remain live
  at Nice10 with empty stderr.
- **Classification:** `PRE_ADAPTIVE`. This proves exact prefix replication and
  experiment validity through r63. It neither confirms nor falsifies adaptive
  assumption-order benefit because selector actuation begins only at r192 and
  dynamic policy actuation only at r200.
- **Artifact:** `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R63_BOUNDARY_ANALYSIS_20260724T142220+0200.json`, 8,171 B,
  SHA-256
  `4863bb2b20b24eb0bca7840d8952b0db2ab31c99dfff11ca5dfcdb206c4e33f2`.
- **Next:** Continue the same live PID read-only. Ordinary status0 receipts
  remain append-only and uninterpreted. Next parity boundaries are r127 and
  r191; r199→r200 is the first receipt-linked dynamic actuation proof.

## O1C-0237 r127 — exact pre-adaptive parity boundary

- **Recorded:** 2026-07-24T17:56:21+02:00
- **Boundary:** The launchd-hosted retry completed r0..127 with 128 durable
  receipts and 128 durable ACKs; r128 was issued naturally without
  intervention.
- **Exact matched control:** All 40 committed deterministic parity fields equal
  O1C-0213 for every receipt: 5,120/5,120 exact equalities, zero mismatches,
  candidate/control prefix projection SHA
  `62ae8b636e5e3e674a4c114f236c6aec8ba45be20588710e9edd3c4cbc793036`.
- **Endpoint:** 128×status0 at width238, no status10/status20/core/model,
  nonterminal. Cumulative r127 telemetry is 524,387 conflicts, 1,293,714
  decisions and 46,532,702,624 propagations.
- **Durability/isolation:** ACK r127→r128 has the complete fsync chain and
  selector generation1826 with unchanged policy SHA `878a978f…b751`.
  Snapshot mode copied only checkpoint-bound complete lines, excluded no
  complete receipt/ACK, sent no process signal, wrote no runtime file and read
  no target/reveal. Controller/native PID48746/48792 remained live at Nice10
  with empty stderr.
- **Classification:** `PRE_ADAPTIVE`. This extends exact experiment-prefix
  validation through r127. It neither confirms nor falsifies adaptive
  assumption-order benefit because selector actuation begins only at r192 and
  dynamic receipt-derived policy actuation only at r200.
- **Artifact:** `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R127_BOUNDARY_ANALYSIS_20260724T175615+0200.json`, 8,189 B,
  mode0444, SHA-256
  `0307f43b3d6b5cab8dab2a37ad058fb08b9a217b320f826f9e5927b2d4b21569`.
- **Next:** Continue the same live PID read-only. Ordinary status0 receipts
  remain append-only and uninterpreted. Next parity boundary is r191; r199 and
  the ACK-r199→native-r200 link are the first static-to-dynamic actuation
  boundaries.

## O1C-0237 r191 — exact pre-adaptive parity boundary

- **Recorded:** 2026-07-24T21:44:29+02:00
- **Boundary:** The launchd-hosted retry completed r0..191 with 192 durable
  receipts and 192 durable ACKs; r192 was issued naturally without
  intervention.
- **Exact matched control:** All 40 committed deterministic parity fields equal
  O1C-0213 for every receipt: 7,680/7,680 exact equalities, zero mismatches,
  candidate/control prefix projection SHA
  `75cf51ff632e95ab1c5014f12422da3c557700edd5e185d7f781191972464c6d`.
- **Endpoint:** 192×status0 at width238, no status10/status20/core/model,
  nonterminal. Cumulative r191 telemetry is 786,582 conflicts, 1,711,640
  decisions and 71,109,864,385 propagations.
- **Durability/isolation:** ACK r191→r192 has the complete fsync chain and
  selector generation1890 with frozen static O1 full-order SHA
  `878a978f…b751` and query-order SHA `db9776f2…277b`. Snapshot mode copied
  only checkpoint-bound complete lines, excluded no complete receipt/ACK, sent
  no process signal, wrote no runtime file and read no target/reveal.
  Controller/native PID48746/48792 remained live at Nice10 with empty stderr.
- **Classification:** `PRE_ADAPTIVE`. This completes the fixed r191 parity
  boundary and validates the exact Natural-Order prefix. The analyzer's
  `complete:false` refers only to the separately frozen 200-receipt
  pre-adaptive contract ending at r199; it is not an incomplete r191 boundary.
  Selector performance remains unmeasured until the complete r192..199 block,
  and receipt-derived dynamic actuation begins at r200.
- **Artifact:** `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R191_BOUNDARY_ANALYSIS_20260724T214429+0200.json`, 8,728 B,
  mode0444, SHA-256
  `28919fbde9f96f9941be67bceca7e55fcb2a0173a43fd8109e93856b4f217901`.
- **Next:** Continue the same live PID read-only through fixed r199. Then seal
  the complete static-O1 block and prove the ACK-r199→native-r200 assumption
  order link before interpreting the first adaptive probe.

## O1C-0237 r199/r200 — static calibration and first dynamic actuation

- **Recorded:** r199 analysis `2026-07-24T22:09:34+02:00`; r200 actuation
  analysis `2026-07-24T22:14:04+02:00`.
- **Complete matched prefix:** r0..199 contains 200 durable receipts and ACKs.
  All 40 committed deterministic fields match O1C-0213 on every receipt:
  8,000/8,000 equalities, zero mismatches, complete shared projection SHA
  `4d453b311671c8ade4f68ff6f15cdcbf14993d06a27c94f42a84fc8dc6a0ec9b`.
- **Static O1 calibration:** r192..199 used the frozen full-order SHA
  `878a978f…b751` in native `solver.assume()` on all eight receipts. The block
  is GREEN at RP/RD/RW/K
  `1.6438845170/3.7510525240/0.9978245143/2.4832030055`, the current exact K
  maximum. Conflicts/decisions/propagations are exactly
  `32,774/33,719/3,665,605,496`, identical to O1C-0213. This is the expected
  static calibration replay, not an adaptive advantage.
- **First dynamic publication:** Receipt r199 completed the frozen baseline
  score and ACK r199 atomically published a changed receipt-derived order for
  r200: full SHA `cf412b8e…6841`, query SHA `0704b320…1913`,
  selector generation1898, all durability flags true.
- **Native actuation proof:** Native receipt r200 reports
  `selector_reload_status=updated`, generation1898 and assumption-order SHA
  `cf412b8e…6841`, exactly linking the durable ACK publication to
  `solver.assume()`. Variable count remains238 and the CNF, query, polarities,
  seed and conflict budget are unchanged. r200 is status0 with delta
  conflicts/decisions/propagations `4,097/4,280/512,538,498`, no core/model;
  it is pair0, +phase, row1/8.
- **Classification:** First bounded receipt-derived O1 assumption actuation is
  `PROVEN`. Adaptive performance gain remains `OPEN` until complete
  predeclared blocks/pairs; r200 status0 is only `UNKNOWN-AT-BUDGET`.
- **Artifacts:** r199 static analysis
  `O1C0237_R199_STATIC_O1_BOUNDARY_ANALYSIS_20260724T220934+0200.json`,
  15,917 B, mode0444, SHA
  `71b0c05802a36edeb4ba3fdf458ffa270d5a1116daecca33b49852875c007005`;
  r200 actuation analysis
  `O1C0237_R200_FIRST_DYNAMIC_ACTUATION_ANALYSIS_20260724T221404+0200.json`,
  16,313 B, mode0444, SHA
  `3d30ca269e501bec76714774b1571041145200e5ac104f6b45251ed302c532c6`.
- **Next:** Continue the same live PID read-only. Score the first adaptive
  half-block at fixed r207 and the first complete complementary pair at r215;
  ordinary receipts remain append-only and uninterpreted.

## O1C-0237 r207 — first complete adaptive block

- **Recorded:** 2026-07-24T23:11:20+02:00
- **Boundary:** Exact prefix r0..207 contains 208 status0 receipts and ACKs,
  zero status10/status20/core/model and 16 complete selector ACK→native links.
  r200..207 is pair0's frozen +phase.
- **Candidate block:** RP/RD/RW/K are
  `1.6745850880/3.5792888899/1.7397517924/1.4072287308`; the wall-independent
  structural score is `2.4482287068`. RP/RD pass and the block is structural
  GREEN, but load-sensitive RW and canonical K fail, producing
  `STRUCTURAL_GREEN_COST_CONTENDED`.
- **Matched static control:** O1C-0213 r200..207 is GREEN at RP/RD/RW/K
  `1.6530891948/3.6221437783/0.8225995207/2.4469831920`. Candidate/control
  conflicts, decisions and propagations are
  `32,771/35,221/3,889,959,691` versus
  `32,776/35,367/3,807,424,938`, giving candidate-minus-control
  `-5/-146/+82,534,753`. Structural score is slightly higher in the candidate,
  while wall-sensitive canonical routing is worse.
- **Classification:** `FIRST_ADAPTIVE_BLOCK_STRUCTURAL_GREEN_COST_CONTENDED`.
  This is a positive structural breadcrumb, not a one-block adaptive
  performance claim. The predeclared complementary −phase r208..215 must close
  before pair0 interpretation.
- **Retrospective boundary integrity:** The strict analyzer correctly refused
  after the live checkpoint advanced. The explicit tested retrospective mode
  authenticates the current checkpoint/LIVE/ACK triplet, then supplies only
  exact LF-complete header+r0..207 and ACK0..207 to the sealed analyzer.
  Selected candidate/ACK prefixes are 357,586/162,634 B with SHAs
  `896aa8d6…bfe80`/`b38719dd…b62270`; 5,126/2,352 later bytes are excluded and
  zero post-boundary byte reaches scoring. Runtime files, process state and
  target/reveal remain untouched.
- **Artifact:** `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R207_FIRST_ADAPTIVE_BLOCK_ANALYSIS_20260724T231120+0200.json`,
  23,010 B, mode0444, SHA
  `c6168404d3eaf99db580449885429f0bafd5417d7bdea6b0dd62095ea675df42`.
- **Next:** Continue the same live PID read-only through fixed r215 and
  interpret only the complete complementary pair.

## O1C-0237 r215/r216 — first complete paired O1 learning event

- **Recorded:** fixed-prefix analysis `2026-07-24T23:46:19+02:00`; native
  next-query actuation observed immediately afterward at r216.
- **Boundary:** Exact selected prefix r0..215 contains 216 status0 receipts and
  216 ACKs, zero status10/status20/core/model and 24 complete selector
  ACK→native links. r200..207 and r208..215 are pair0's prospectively frozen
  complementary +/− phases.
- **Matched paired readout:** The +phase has candidate/control
  conflicts/decisions/propagations
  `32,771/35,221/3,889,959,691` versus
  `32,776/35,367/3,807,424,938`; the −phase has
  `32,780/41,380/3,621,648,942` versus
  `32,771/40,092/3,692,349,628`. Across the adaptive pair,
  candidate-minus-control C/D/P is therefore
  `+4/+1,142/+11,834,067`. Both candidate phases are structural GREEN but
  canonical `STRUCTURAL_GREEN_COST_CONTENDED`; both matched controls are GREEN.
  Walltime remains load-sensitive and descriptive.
- **Exact O1 update:** The frozen policy computes plus/minus rewards
  `89166893056/801185` (`111,293.7624343941`) and
  `1828660107293/21625146` (`84,561.7461862685`). Their normalized contrast is
  exactly `463152032640843971/3393342128763928381`
  (`+13.6488457416%`), rounded by the frozen contract to `136,488 ppm`.
  Pair completion changes all 238 bounded carriers from zero to an exactly
  balanced 119×`+136,488` and 119×`-136,488` field.
- **Closed-loop actuation:** ACK r215 atomically publishes generation1914,
  full-order SHA
  `f12f34875b04ee33c40ae846c818494cef5b0977cc8f5cd76786fe981c34ad64`
  and 238-variable query-order SHA
  `c0e6c771e5e2209b2e0cc4a0cc454f5553d984aa6e6d77596428fbec8381790c`
  for r216. The native r216 receipt observes generation1914 and exactly the
  published full-order SHA as its assumption order. Thus the complete chain
  `paired solver receipts → exact contrast → bounded carriers → changed order
  → solver.assume()` is `PROVEN`.
- **Interpretation:** `PROVEN_FIRST_COMPLETE_PAIRED_O1_LEARNING_EVENT`.
  Pair0 has taught the bounded state a nonzero 238-coordinate preference field
  and actuated it prospectively. It does not by itself establish a cumulative
  performance advantage; that limb remains `OPEN` under the unchanged
  predeclared multi-pair and terminal comparison.
- **Boundary integrity/artifact:** Authenticated retrospective mode supplied
  only exact header+r0..215 and ACK0..215 to the sealed analyzer. It excluded
  1,702 candidate and 784 ACK bytes already present beyond the selected prefix;
  zero post-boundary bytes reached scoring. No signal, runtime write or
  target/reveal read occurred. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R215_FIRST_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260724T234619+0200.json`
  is 29,477 B, mode0444, SHA
  `1700ecb5ddd24cd04a38784639c3a274904b06f2d62aa32de4fa01e3ab5b3a7c`.
- **Next:** Keep the same launchd/native processes untouched. Observe the first
  carrier-informed pair1 block at fixed r223 and the complete pair1 contrast at
  r231; ordinary status0 receipts remain append-only and uninterpreted.

## O1C-0237 r223 — first complete carrier-informed block

- **Recorded:** 2026-07-25T00:21:22+02:00.
- **Boundary:** Exact r0..223 contains 224 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 32 complete selector ACK→native links.
  r216..223 is pair1's frozen −phase and uses the nonzero pair0-derived carrier
  field throughout.
- **Candidate versus static control:** Candidate RP/RD/RW/K/structural score is
  `1.6424517683/3.4831192245/1.7425579931/1.3725976220/2.3918309576`,
  structural GREEN but canonical `STRUCTURAL_GREEN_COST_CONTENDED`. O1C-0213
  control is GREEN at RP/RD/RW/K/structural score
  `1.7115504210/3.3966895267/0.8173446635/2.4111419265/2.4111419265`.
  Candidate/control conflicts, decisions and propagations are
  `32,772/38,350/3,791,480,189` versus
  `32,769/37,722/3,873,808,819`, so the exact candidate-minus-control delta is
  `+3/+628/-82,328,630`. The learned order reduces propagations while spending
  more decisions; this is a mixed structural tradeoff, not a one-block winner.
- **Frozen policy state:** Block completion stores pair1's exact −score
  `787102966606/7409753`. Pair1 is deliberately incomplete, so the existing
  119/119 `±136,488` carrier field does not update yet. ACK r223 atomically
  publishes generation1922 with changed full/query order SHA
  `9533138ee140c42b1652961eca0220237cda3711467520e714ac3b8c30c4805b` /
  `431631accdad305f8d8111afa173a985e21b37e744d1935ae12bae10c0c3b5cc`
  for complementary r224.
- **Classification:** `FIRST_CARRIER_INFORMED_BLOCK_MIXED_STRUCTURAL_TRADEOFF`.
  The first learned field has now driven a complete prospective block and
  changed real solver work. Cumulative adaptive performance, pair1 contrast and
  its second carrier update remain `OPEN` until r231.
- **Boundary integrity/artifact:** The checkpoint was exactly at attempt_count
  224, so copied-boundary mode selected all and only r0..223 plus ACK0..223,
  excluded no complete later row and supplied zero post-boundary bytes to
  scoring. No signal, runtime write or target/reveal read occurred. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R223_FIRST_CARRIER_INFORMED_BLOCK_ANALYSIS_20260725T002122+0200.json`
  is 36,923 B, mode0444, SHA
  `150c484eb60216a85d3a435cb806f9b5755a361ce2a1038f5ee0450291369fd9`.
- **Next:** Keep O1C-0237 untouched through the complementary r224..231 phase,
  then seal the complete pair1 contrast and carrier transition at fixed r231.

## O1C-0237 r231/r232 — second pair and first multi-pair superposition

- **Recorded:** fixed r231 analysis `2026-07-25T01:08:58+02:00`; native
  composed-order actuation observed at r232.
- **Boundary:** Exact r0..231 contains 232 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 40 complete selector ACK→native links.
  r216..223 is Pair1's −phase and r224..231 its complementary +phase.
- **Pair1 matched work:** Candidate/control Pair1 totals are
  conflicts `65,545/65,539`, decisions `83,898/79,398` and propagations
  `7,478,801,518/7,685,960,578`. Candidate-minus-control is therefore
  `+6/+4,500/-207,159,060`, or
  `+0.0091549%/+5.6676491%/-2.6952917%`. Both candidate blocks are structural
  GREEN but canonical `STRUCTURAL_GREEN_COST_CONTENDED`; both controls are
  GREEN. This is an exact decision/propagation tradeoff.
- **Second exact O1 update:** Frozen minus/plus reward scores are
  `787102966606/7409753` (`106,225.2637309233`) and
  `3808810550837/46056174` (`82,699.2392124669`). Their normalized contrast is
  exactly `-8028605780426012183/64473296591418238705`
  (`-12.4526062802%`), rounded to `-124,526 ppm`.
- **Holographic superposition:** The policy first decays Pair0's `±136,488`
  carriers by fixed `31/32`, rounding their magnitude to `132,223`, then
  superposes Pair1's signed phase contribution `124,526`. The exact resulting
  field has four levels: `-256,749`×55, `-7,697`×64, `+7,697`×64 and
  `+256,749`×55. All 238 carriers remain nonzero; 119 are positive, 119
  negative and their sum is zero. This is retained multi-pair evidence, not a
  reset or candidate-indexed table.
- **Native actuation:** ACK r231 atomically publishes generation1930,
  full-order SHA
  `d306e1c4a1eab77ff0a2b228069895414a03de014ea6ea20ceb353562bbb30ea`
  and query-order SHA
  `83d7ee0abfde8ae65c01d5302a1d07b5dc08b2175dad6b8c4efe9c372439976e`.
  Native r232 reports `selector_reload_status=updated`, generation1930,
  assumption source `selector`, count238 and exactly the published full SHA in
  `solver.assume()`.
- **Cumulative adaptive readout:** Across r200..231, candidate/control C/D/P is
  `131,096/160,499/14,990,410,151` versus
  `131,086/154,857/15,185,735,144`. Candidate-minus-control is
  `+10/+5,642/-195,324,993`, or
  `+0.0076286%/+3.6433613%/-1.2862400%`. No aggregate winner is promoted yet.
- **Classification:** `PROVEN_TWO_PAIR_HOLOGRAPHIC_EVIDENCE_SUPERPOSITION_AND_NATIVE_ACTUATION`.
  Two independently measured solver contrasts now coexist in one bounded
  carrier field and jointly determine the next native assumption order.
  Terminal performance advantage, core/model, bit and key recovery remain
  `OPEN` under the frozen ladder.
- **Boundary integrity/artifact:** Exact checkpoint attempt_count232 allowed
  copied-boundary mode to select all and only r0..231 plus ACK0..231, with zero
  later bytes, signals, runtime writes or target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R231_SECOND_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T010858+0200.json`
  is 43,553 B, mode0444, SHA
  `4dd2493b0f9478216f3a4d3b2cecf795de5d9efad0a80fe6eb0d17ae1396f0c1`.
- **Next:** Keep the same processes untouched. Observe the first block under
  the composed two-pair field at r239 and close Pair2 at r247.

## O1C-0237 r239 — first block under the two-pair superposition

- **Recorded:** 2026-07-25T01:55:53+02:00.
- **Boundary:** Exact r0..239 contains 240 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 48 complete selector ACK→native links.
  r232..239 is Pair2's +phase and holds the four-level two-pair carrier field
  fixed throughout.
- **Matched work:** Candidate/control conflicts are exactly `32,773/32,773`,
  decisions `42,726/40,990` and propagations
  `3,494,783,764/3,919,187,578`. Candidate-minus-control is
  `0/+1,736/-424,403,814`, or
  `0%/+4.2351793%/-10.8288722%`. This is the strongest per-block propagation
  reduction so far, paired with a smaller decision increase.
- **Frozen scoring:** Candidate RP/RD/RW/K/structural score is
  `1.4721485286/3.1347743626/2.0362203947/1.0550041664/2.1482210001`;
  static control is GREEN at
  `1.6701088768/3.1484908018/0.8267028547/2.2931032328/2.2931032328`.
  Candidate is canonical `NOT_GREEN` because RP misses the unchanged 1.5 guard
  and load-sensitive RW/K also fail. The metric and threshold remain exactly
  predeclared; the work-vector reduction is reported separately, not promoted
  into a rewritten GREEN criterion.
- **Cumulative adaptive work:** Across r200..239, candidate/control C/D/P is
  `163,869/203,225/18,485,193,915` versus
  `163,859/195,847/19,104,922,722`. Candidate-minus-control is
  `+10/+7,378/-619,728,807`, or
  `+0.0061028%/+3.7672265%/-3.2438174%`.
- **Pair2 state:** The exact +score
  `7227739910844941/84348574623` is retained without updating carriers.
  ACK r239 atomically publishes generation1938 with complementary full/query
  SHA `8a77732c81dfe172a7fea44eceab58add46f2fc51de2e159f323990952987f0c` /
  `632619bc8786f135c71bc87e3cc25f0287595806944d45f259da02f078e891ac`
  for r240. The full Pair2 contrast and third superposition wait for r247.
- **Classification:** `TWO_PAIR_FIELD_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  The composed field materially changes real solver work in the favorable
  propagation direction, but a complete Pair2 and terminal aggregate judgment
  remain `OPEN`.
- **Boundary integrity/artifact:** Exact checkpoint attempt_count240 allowed
  all and only r0..239 plus ACK0..239 into the sealed analyzer, with zero later
  bytes, signals, runtime writes or target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R239_FIRST_TWO_PAIR_FIELD_BLOCK_ANALYSIS_20260725T015553+0200.json`
  is 50,005 B, mode0444, SHA
  `b4c3cb55b5ef8ffe5cc4284d1f73d76d72a8fe6f7f065181ad4777ddff87f0ed`.
- **Next:** Keep O1C-0237 untouched through complementary r240..247, then seal
  Pair2's exact contrast, third carrier transition and matched pair-level work.

## O1C-0237 r247/r248 — third pair and exact eight-level superposition

- **Recorded:** fixed r247 analysis `2026-07-25T02:48:05+02:00`; native
  composed-order actuation observed at r248.
- **Boundary:** Exact r0..247 contains 248 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 56 complete selector ACK→native links.
  r232..239 is Pair2's +phase and r240..247 its complementary −phase.
- **Pair2 matched work:** Candidate/control Pair2 totals are
  conflicts `65,545/65,544`, decisions `79,543/76,484` and propagations
  `7,244,163,281/7,650,318,654`. Candidate-minus-control is
  `+1/+3,059/-406,155,373`, or
  `+0.0015257%/+3.9995293%/-5.3089994%`.
- **Third exact O1 update:** Frozen plus/minus reward scores are
  `7227739910844941/84348574623` (`85,688.9395363190`) and
  `281319769975/2569446` (`109,486.5468957122`). Their normalized contrast is
  exactly `-839049000764696937/6881439566231067613`
  (`-12.1929284227%`), rounded to `-121,929 ppm`.
- **Eight-level holographic field:** Fixed decay and the third signed phase
  expand the previous four-level state to
  `-370,655`×33, `-129,385`×31, `-126,797`×22, `-114,473`×29,
  `+114,473`×33, `+126,797`×26, `+129,385`×35 and `+370,655`×29.
  All 238 carriers remain nonzero, with 123 positive, 115 negative and total
  sum zero. This is three retained contrast dimensions in one bounded field,
  not a reset or candidate-indexed table.
- **Native actuation:** ACK r247 atomically publishes generation1946,
  full-order SHA
  `b7bebd299066cfbbde420b99537837caa1e76d2305499c99cdac4325c5c76eb2`
  and query-order SHA
  `4668a3ccbaa2d08ef0ee6e2d9d93b52e1ea303eda34b87e05555dc90bc67c765`.
  Native r248 reports `selector_reload_status=updated`, generation1946,
  assumption source `selector`, count238 and exactly the published full SHA in
  `solver.assume()`.
- **Cumulative adaptive readout:** Across r200..247, candidate/control C/D/P is
  `196,641/240,042/22,234,573,432` versus
  `196,630/231,341/22,836,053,798`. Candidate-minus-control is
  `+11/+8,701/-601,480,366`, or
  `+0.0055943%/+3.7611145%/-2.6339068%`.
- **Classification:** `PROVEN_THREE_PAIR_EIGHT_LEVEL_HOLOGRAPHIC_SUPERPOSITION_AND_NATIVE_ACTUATION`.
  Three independent solver contrasts coexist in one bounded carrier field and
  jointly determine the next native assumption order. Terminal performance
  advantage, core/model, bit and key recovery remain `OPEN`.
- **Boundary integrity/artifact:** Exact checkpoint attempt_count248 allowed
  copied-boundary mode to select all and only r0..247 plus ACK0..247, with zero
  later bytes, signals, runtime writes or target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R247_THIRD_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T024805+0200.json`
  is 56,646 B, mode0444, SHA
  `32470ce755f697068cca0c394975492347cd06ea25ee18688af4844ba1ff4578`.
- **Next:** Keep the same processes untouched. Observe the first block under
  the three-pair/eight-level field at r255 and close Pair3 at r263.

## O1C-0237 r255 — first block under the three-pair/eight-level field

- **Recorded:** 2026-07-25T03:40:17+02:00.
- **Boundary:** Exact r0..255 contains 256 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 64 complete selector ACK→native links.
  r248..255 is Pair3's −phase and holds the eight-level three-pair carrier field
  fixed throughout.
- **Matched work:** Candidate/control conflicts are exactly `32,772/32,772`,
  decisions `42,078/43,617` and propagations
  `3,774,094,965/3,768,168,634`. Candidate-minus-control is
  `0/-1,539/+5,926,331`, or
  `0%/-3.5284407%/+0.1572735%`. This is the first learned-field block to
  reduce decisions against the static control, with propagation work remaining
  within 0.16%.
- **Frozen scoring:** Candidate RP/RD/RW/K/structural score is
  `1.6274757001/3.1205265960/2.0503410746/1.0991199444/2.2535707680`;
  static control is GREEN at
  `1.6214202138/2.7512946547/0.8628183891/2.1121090804/2.1121090804`.
  Candidate is structurally GREEN and its structural score is
  `+6.6976507%` over control. Its canonical route is
  `STRUCTURAL_GREEN_COST_CONTENDED` solely because load-sensitive RW/K fail.
  The metric and thresholds remain exactly predeclared.
- **Cumulative adaptive work:** Across r200..255, candidate/control C/D/P is
  `229,413/282,120/26,008,668,397` versus
  `229,402/274,958/26,604,222,432`. Candidate-minus-control is
  `+11/+7,162/-595,554,035`, or
  `+0.0047951%/+2.6047615%/-2.2385696%`.
- **Pair3 state:** The exact −score
  `249698205607680/2647927973` is retained without updating carriers.
  ACK r255 atomically publishes generation1954 with complementary full/query
  SHA `d4b7daa438a1ff9ad0fab31a8057b83382e45b256dad3c500d5d956d8be46f42` /
  `c2e73099c491167a57417cdc6aa2657ebafba15d2b43cef3ab2ea19aaa6b6d66`
  for r256. Native observation of that publication is outside the r255
  boundary; the full Pair3 contrast and fourth carrier update wait for r263.
- **Classification:** `FIRST_THREE_PAIR_FIELD_DECISION_REDUCTION_NEAR_FLAT_PROPAGATION_TRADEOFF`.
  The three-pair field now shows a favorable decision shift with almost-flat
  propagation work in one complete prospective block. A complete Pair3,
  terminal aggregate advantage, core/model, bit and key recovery remain
  `OPEN`.
- **Boundary integrity/artifact:** Exact checkpoint attempt_count256 allowed
  all and only r0..255 plus ACK0..255 into the sealed analyzer, with zero later
  bytes, signals, runtime writes or target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R255_FIRST_THREE_PAIR_FIELD_BLOCK_ANALYSIS_20260725T034017+0200.json`
  is 63,069 B, mode0444, SHA
  `680022760e049d6c4653da69ee5f16e9f02f3e83af9671e91fce43333053261b`.
- **Next:** Keep O1C-0237 untouched through complementary r256..263, then seal
  Pair3's exact contrast, pair-level work and fourth carrier transition.

## O1C-0237 r263/r264 — first complete adaptive work advantage and fourth superposition

- **Recorded:** fixed r263 analysis `2026-07-25T04:28:35+02:00`; native
  four-pair-order actuation observed at r264.
- **Boundary:** Exact r0..263 contains 264 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 72 complete selector ACK→native links.
  r248..255 is Pair3's −phase and r256..263 its complementary +phase.
- **Pair3 matched work:** Candidate/control C/D/P is
  `65,546/85,077/7,357,129,434` versus
  `65,546/92,180/7,377,673,172`. Candidate-minus-control is therefore
  `0/-7,103/-20,543,738`, or
  `0%/-7.7055760%/-0.2784582%`. This is the first complete adaptive pair with
  simultaneous decision and propagation reduction at identical conflicts.
  The complementary r256..263 block alone is
  `0/-5,564/-26,470,069` (`0%/-11.4572823%/-0.7333436%`) and its structural
  score `2.1143313412` is `+7.8019152%` over control `1.9613114820`.
- **Fourth exact O1 update:** Frozen minus/plus reward scores are
  `249698205607680/2647927973` (`94,299.4704364189`) and
  `15305847354/184393` (`83,006.6616086294`). Their normalized contrast is
  exactly `-306323325971794711/4809521254763420649`
  (`-6.3691022400%`), rounded to `-63,691 ppm`.
- **Sixteen-level holographic field:** Fixed `31/32` decay and the fourth
  signed phase expand the previous eight-level state to
  `-422,763`×18, `-295,381`×15, `-189,033`×16, `-186,526`×12,
  `-174,587`×17, `-61,651`×15, `-59,144`×10, `-47,205`×12,
  `+47,205`×19, `+59,144`×9, `+61,651`×17, `+174,587`×14,
  `+186,526`×17, `+189,033`×18, `+295,381`×11 and `+422,763`×18.
  All 238 carriers remain nonzero; 123 are positive, 115 negative, L1 is
  `44,707,870` and deterministic integer rounding leaves signed sum `4`.
  This is four retained solver contrasts in one bounded field, not a reset or
  candidate-indexed table.
- **Native actuation:** ACK r263 atomically publishes generation1962,
  full-order SHA
  `7cdb6aa611a9d7ed63c03cb1fcdcb7873a695ebbef4332d7c545461a9d3b76b7`
  and query-order SHA
  `ec2e12d068ccbf6154abe4b89e8f446a831c33db81030864d2929b0118e209f4`.
  Native r264 reports `selector_reload_status=updated`, generation1962,
  assumption source `selector`, count238 and exactly the published full SHA in
  `solver.assume()`.
- **Cumulative adaptive readout:** Across r200..263, candidate/control C/D/P is
  `262,187/325,119/29,591,702,866` versus
  `262,176/323,521/30,213,726,970`. Candidate-minus-control is
  `+11/+1,598/-622,024,104`, or
  `+0.0041957%/+0.4939401%/-2.0587467%`. Relative to r247, the decision
  overhead has contracted from `+8,701` to `+1,598` while the propagation
  reduction deepened.
- **Classification:** `PROVEN_FIRST_COMPLETE_ADAPTIVE_PAIR_STRUCTURAL_WORK_ADVANTAGE_AND_FOUR_PAIR_16_LEVEL_ACTUATION`.
  The frozen persistent identity now contains one full adaptive pair whose
  conflicts are equal and whose decisions and propagations are both lower than
  static O1 control, followed by exact bounded-state update and native use.
  Terminal aggregate advantage, Core/SAT/model, bit and key recovery remain
  `OPEN`.
- **Boundary integrity/artifact:** Exact checkpoint attempt_count264 allowed
  all and only r0..263 plus ACK0..263 into the sealed analyzer, with zero later
  bytes, signals, runtime writes or target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R263_FOURTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T042835+0200.json`
  is 69,702 B, mode0444, SHA
  `efa67db500307bd8c3495db0e03944257e110675c969818e35611ad1b1f62b1e`.
- **Next:** Keep the same processes untouched. Observe the first block under
  the four-pair/16-level field at r271 and close Pair4 at r279.

## O1C-0237 r271 — first block under the four-pair/16-level field

- **Recorded:** 2026-07-25T05:19:36+02:00.
- **Boundary:** Exact r0..271 contains 272 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 80 complete selector ACK→native links.
  r264..271 is Pair4's +phase and holds the 16-level four-pair carrier field
  fixed throughout.
- **Matched work:** Candidate/control conflicts are `32,774/32,775`, decisions
  `44,014/45,078` and propagations
  `3,767,094,264/3,516,723,249`. Candidate-minus-control is
  `-1/-1,064/+250,371,015`, or
  `-0.0030511%/-2.3603532%/+7.1194404%`. The learned field reduces conflicts
  and decisions while spending more propagations in this block.
- **Frozen scoring:** Candidate RP/RD/RW/K/structural score is
  `1.5823844227/3.2182999878/2.0045636126/1.1257693453/2.2566762658`;
  static control is `NOT_GREEN` at
  `1.4893019405/3.2336015024/0.8428780642/2.1944951566/2.1944951566`.
  Candidate is structurally GREEN and its structural score is
  `+2.8335041%` over control, but its canonical route remains
  `STRUCTURAL_GREEN_COST_CONTENDED` due load-sensitive RW/K. Control misses
  only the unchanged RP 1.5 gate. No metric or threshold changed.
- **Cumulative adaptive work:** Across r200..271, candidate/control C/D/P is
  `294,961/369,133/33,358,797,130` versus
  `294,951/368,599/33,730,450,219`. Candidate-minus-control is
  `+10/+534/-371,653,089`, or
  `+0.0033904%/+0.1448729%/-1.1018326%`.
- **Pair4 state:** The exact +score
  `456997647607808/4832908683` is retained without updating carriers.
  ACK r271 atomically publishes generation1970 with complementary full/query
  SHA `4ff95f1287e284fb25fed6c179b5c115c1328307016ce253f7bf24b9b2fd5821` /
  `db878c3e0b6887bf6cc193b16f0834954224ef07418dc45f1aa01cbfc65f069e`
  for r272. Native observation of that publication is outside the r271
  boundary; the full Pair4 contrast and fifth carrier update wait for r279.
- **Classification:** `FOUR_PAIR_FIELD_CONFLICT_DECISION_REDUCTION_PROPAGATION_TRADEOFF`.
  The four-pair field preserves a favorable conflict/decision shift in one
  complete prospective block but gives back propagation work. A complete
  Pair4, terminal aggregate advantage, Core/SAT/model, bit and key recovery
  remain `OPEN`.
- **Boundary integrity/artifact:** Exact checkpoint attempt_count272 allowed
  all and only r0..271 plus ACK0..271 into the sealed analyzer, with zero later
  bytes, signals, runtime writes or target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R271_FIRST_FOUR_PAIR_FIELD_BLOCK_ANALYSIS_20260725T051936+0200.json`
  is 76,222 B, mode0444, SHA
  `0773ce75b229972e65a9681b4bb10ea42e75da52cea80fe963e8e5b943a3770f`.
- **Next:** Keep O1C-0237 untouched through complementary r272..279, then seal
  Pair4's exact contrast, pair-level work and fifth carrier transition.

## O1C-0237 r279/r280 — fifth pair and exact 32-level superposition

- **Recorded:** fixed r279 analysis `2026-07-25T06:06:28+02:00`; native
  five-pair-order actuation observed at r280.
- **Boundary:** Exact r0..279 contains 280 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 88 complete selector ACK→native links.
  r264..271 is Pair4's +phase and r272..279 its complementary −phase.
- **Pair4 matched work:** Candidate/control C/D/P is
  `65,546/90,435/7,169,999,110` versus
  `65,547/87,061/6,888,326,591`. Candidate-minus-control is therefore
  `-1/+3,374/+281,672,519`, or
  `-0.0015256%/+3.8754437%/+4.0891284%`. Pair4 is a local structural-work
  disadvantage. This is retained as the exact prospective result and does not
  reinterpret Pair3's simultaneous decision/propagation reduction.
- **Fifth exact O1 update:** Frozen plus/minus reward scores are
  `456997647607808/4832908683` (`94,559.5453138439`) and
  `3581262512280/47461921` (`75,455.4901450365`). Their normalized contrast is
  exactly `547758944530902018991/4874737617456003550801`
  (`+11.2366856950%`), rounded to `112,367 ppm`.
- **Thirty-two-level holographic field:** Fixed `31/32` decay and the fifth
  signed phase expand the previous 16-level state to
  `-521,919`×11, `-398,517`×7, `-297,185`×7, `-295,493`×4,
  `-293,064`×9, `-281,498`×5, `-173,783`×8, `-172,091`×8,
  `-169,663`×4, `-158,097`×6, `-70,759`×12, `-68,330`×3,
  `-66,637`×7, `-56,764`×12, `-55,071`×4, `-52,643`×14,
  `+52,643`×7, `+55,071`×6, `+56,764`×6, `+66,637`×6,
  `+68,330`×10, `+70,759`×12, `+158,097`×12, `+169,663`×5,
  `+172,091`×3, `+173,783`×6, `+281,498`×8, `+293,064`×7,
  `+295,493`×6, `+297,185`×6, `+398,517`×5 and `+521,919`×12.
  All 238 carriers remain nonzero; 117 are positive, 121 negative, L1 is
  `46,782,602` and deterministic integer rounding leaves signed sum `6`.
  This is five retained solver contrasts in one bounded field, not a reset or
  candidate-indexed table.
- **Native actuation:** ACK r279 atomically publishes generation1978,
  full-order SHA
  `8dacd2631c828e5dceb0b069eb8312299122dd104e92dee3e9de06f07b34bfc5`
  and query-order SHA
  `abacd1b6b4c2fa83bce58104b44503230ead812cbbb4b00022a5e039b460fdca`.
  Native r280 reports `selector_reload_status=updated`, generation1978,
  assumption source `selector`, count238 and exactly the published full SHA in
  `solver.assume()`.
- **Cumulative adaptive readout:** Across r200..279, candidate/control C/D/P is
  `327,733/415,554/36,761,701,976` versus
  `327,723/410,582/37,102,053,561`. Candidate-minus-control is
  `+10/+4,972/-340,351,585`, or
  `+0.0030514%/+1.2109639%/-0.9173389%`. This remains a mixed aggregate work
  tradeoff: lower propagations, higher decisions, essentially equal conflicts.
- **Classification:** `PROVEN_FIVE_PAIR_32_LEVEL_HOLOGRAPHIC_SUPERPOSITION_AND_NATIVE_ACTUATION`.
  The frozen persistent identity retains five solver-derived contrasts in one
  bounded state and natively actuates the resulting 32-level field. Pair4 local
  work advantage is not supported; terminal aggregate advantage,
  Core/SAT/model, bit and key recovery remain `OPEN`.
- **Boundary integrity/artifact:** Exact checkpoint attempt_count280 allowed
  all and only r0..279 plus ACK0..279 into the sealed analyzer, with zero later
  bytes, signals, runtime writes or target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R279_FIFTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T060621+0200.json`
  is 82,894 B, mode0444, SHA
  `14db3a34b4d933ae1f04f954983225ec7d4c2ea1cc33a8d120b341151ac6ec5c`.
- **Next:** Keep the same processes untouched. Observe the first block under
  the five-pair/32-level field at r287 and close Pair5 at r295.

## O1C-0237 r287 — first block under the five-pair/32-level field

- **Recorded:** 2026-07-25T06:51:59+02:00.
- **Boundary:** Exact r0..287 contains 288 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 96 complete selector ACK→native links.
  r280..287 is Pair5's −phase and holds the 32-level five-pair carrier field
  fixed throughout.
- **Matched work:** Candidate/control conflicts are `32,775/32,775`, decisions
  `40,550/44,521` and propagations
  `3,761,586,697/3,845,275,892`. Candidate-minus-control is
  `0/-3,971/-83,689,195`, or
  `0%/-8.9193864%/-2.1764159%`. The learned field simultaneously reduces both
  structural work axes at identical conflicts in this prospective block.
- **Frozen scoring:** Candidate RP/RD/RW/K/structural score is
  `1.6075494590/3.1392807389/1.8797394231/1.1950872132/2.2464525487`;
  static control is GREEN at
  `1.6651414993/3.0222712823/0.8314652622/2.2433255079/2.2433255079`.
  Candidate is structurally GREEN and its structural score is
  `+0.1393931%` over control, but its canonical route remains
  `STRUCTURAL_GREEN_COST_CONTENDED` due load-sensitive RW/K. No metric or
  threshold changed.
- **Cumulative adaptive work:** Across r200..287, candidate/control C/D/P is
  `360,508/456,104/40,523,288,673` versus
  `360,498/455,103/40,947,329,453`. Candidate-minus-control is
  `+10/+1,001/-424,040,780`, or
  `+0.0027739%/+0.2199502%/-1.0355762%`. Relative to r279, decision overhead
  contracts `4,972→1,001` while propagation saving grows
  `340,351,585→424,040,780`.
- **Pair5 state:** The exact −score
  `1926882722258/20563353` is retained without updating carriers.
  ACK r287 atomically publishes generation1986 with complementary full/query
  SHA `033d43659c101d1a20e4977384c05a275763ab0b69fe40ffe35df64c16f700ab` /
  `25877111ecf34e8c286087f11b6a2aec8f362855653228420464fa195d411b19`
  for r288. Native observation of that publication is outside the r287
  boundary; the full Pair5 contrast and sixth carrier update wait for r295.
- **Classification:** `FIRST_FIVE_PAIR_FIELD_EQUAL_CONFLICT_DECISION_PROPAGATION_REDUCTION`.
  The five-pair field produces a second prospectively fixed structural-work
  gain after Pair3, now within a single complete eight-query phase. Complete
  Pair5 work, terminal aggregate advantage, Core/SAT/model, bit and key
  recovery remain `OPEN`.
- **Boundary integrity/artifact:** Exact checkpoint attempt_count288 allowed
  all and only r0..287 plus ACK0..287 into the sealed analyzer, with zero later
  bytes, signals, runtime writes or target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R287_FIRST_FIVE_PAIR_FIELD_BLOCK_ANALYSIS_20260725T065159+0200.json`
  is 89,325 B, mode0444, SHA
  `98d603025d1132e551f4d1d7957d6edb9db1ed8e83f138ce5aa97d4173229967`.
- **Next:** Keep O1C-0237 untouched through complementary r288..295, then seal
  Pair5's exact contrast, pair-level work and sixth carrier transition.

## O1C-0237 r295/r296 — sixth pair, cumulative dual-axis crossover and actuation

- **Recorded:** fixed analysis `2026-07-25T07:39:30+02:00`; ordinary native
  actuation receipt observed read-only at `2026-07-25T07:45:01+02:00`.
- **Boundary:** Exact r0..295 contains 296 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model and 104 complete selector ACK→native links.
  The frozen analyzer admits exactly r0..295 and matched O1C-0213 control bytes;
  it excludes no incomplete line and reads no target/reveal.
- **Complete Pair5 work:** r280..287 uses full/query SHA
  `8dacd2631c828e5dceb0b069eb8312299122dd104e92dee3e9de06f07b34bfc5` /
  `abacd1b6b4c2fa83bce58104b44503230ead812cbbb4b00022a5e039b460fdca`;
  r288..295 uses
  `033d43659c101d1a20e4977384c05a275763ab0b69fe40ffe35df64c16f700ab` /
  `25877111ecf34e8c286087f11b6a2aec8f362855653228420464fa195d411b19`.
  Candidate/control C/D/P totals are
  `65,552/94,653/7,148,056,632` versus
  `65,548/103,615/7,206,950,757`. Candidate-minus-control is exactly
  `+4/-8,962/-58,894,125`, or
  `+0.006102398243%/-8.649326834918%/-0.817185061835%`.
  Pair5 therefore preserves the dual decision/propagation reduction seen in
  its first phase with only four additional conflicts over sixteen windows.
- **Frozen learning signal:** Pair5 −/+ scores are
  `1926882722258/20563353` (`93,704.6950591180`) and
  `1755245234299/27319317` (`64,249.2355976176`). Their normalized contrast is
  exactly `-5515797518910404413/29578282421882434111`
  (`-18.648133249379%`), rounded once by the predeclared policy to
  `-186,481 ppm`.
- **Six-pair bounded state:** Fixed `31/32` decay and sixth-phase signed binding
  leave 238/238 carriers nonzero, with positive/negative/zero counts
  `126/112/0`, signed sum `6`, L1 `56,945,052` and extrema
  `-692,090/+692,090`. The 238 coordinates occupy 62 signed levels across 32
  magnitudes; only `+239,831` and `-354,833` lack their opposite sign.
  Exact signed multiplicities are:
  - negative:
    `-692090×5, -572544×3, -474379×4, -472740×3, -470387×3,`
    `-459182×4, -354833×4, -353194×3, -350842×1, -339637×3,`
    `-319128×6, -255029×6, -252676×1, -251036×4, -241471×7,`
    `-237479×10, -199582×4, -135483×1, -133131×2, -131491×3,`
    `-121926×4, -120286×3, -117933×2, -101417×3, -99778×1,`
    `-97425×6, -86220×1, -33325×5, -22120×3, -19768×1,`
    `-18129×6`;
  - positive:
    `18129×4, 19768×5, 22120×3, 33325×3, 86220×3, 97425×5,`
    `99778×2, 101417×4, 117933×6, 120286×2, 121926×3,`
    `131491×5, 133131×4, 135483×4, 199582×4, 237479×6,`
    `239831×4, 241471×3, 251036×2, 252676×7, 255029×10,`
    `319128×10, 339637×7, 350842×2, 353194×2, 459182×5,`
    `470387×2, 472740×4, 474379×2, 572544×1, 692090×2`.
  This is six retained solver-derived pair contrasts in a fixed 238-coordinate
  field, not a candidate-indexed table or state growth in stream length.
- **Cumulative adaptive crossover:** Across r200..295, candidate/control C/D/P
  is `393,285/510,207/43,909,758,608` versus
  `393,271/514,197/44,309,004,318`. Candidate-minus-control is exactly
  `+14/-3,990/-399,245,710`, or
  `+0.003559886185%/-0.775967187673%/-0.901048705890%`. This is the first
  prospectively fixed cumulative adaptive prefix with both decisions and
  propagations below static O1 control at near-identical conflicts. Walltime is
  intentionally descriptive/load-sensitive: candidate/control is
  `34,176,042,225/7,680,452,024 µs` because concurrent machine load differs.
- **Publication and native actuation:** ACK r295 atomically publishes
  generation1994, full-order SHA
  `a53d242b8a51140ec1a47b9f6223eab30f84607eb83ad19c6df8cc78ace5508e`
  and query-order SHA
  `210b49710370d2512104a0128dbf146bc571bc5dc672d2a7e07affaf49340844`.
  The exact r295 artifact correctly records native observation as pending.
  Outside that fixed analysis, r296 naturally returns status0 with
  `selector_reload_status=updated`, expected/observed generation `1994`,
  assumption source `selector`, count238 and expected/observed/actual full SHA
  all equal to `a53d242b…5508e` inside `solver.assume()`. ACK r296 republishes
  the same order at generation1995. This proves sixth-pair actuation without
  promoting r296 into a separate science boundary.
- **Classification:**
  `PROVEN_SIX_PAIR_62_SIGNED_LEVEL_SUPERPOSITION_AND_FIRST_CUMULATIVE_DECISION_PROPAGATION_CROSSOVER`.
  Pair3 remains the exact complete-pair equal-conflict work winner; Pair5 and
  the cumulative prefix add independent work evidence. Terminal advantage,
  broader identities, Core/SAT/model, key bit, entropy and recovery remain
  `OPEN`.
- **Boundary integrity/artifact:** The analyzer reports zero process signals,
  zero runtime writes, zero target/reveal reads and exact selected prefixes.
  Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R295_SIXTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T073930+0200.json`
  is 95,988 B, mode0444, SHA
  `abb4eff6b8937cf120102cb32d7a1da600114d073694b28b1fcfc0ed4fcef9e2`.
  Companion
  `O1C0237_R295_SIX_PAIR_CARRIER_CENSUS_20260725T074951+0200.json` freezes the
  complete 238-vector and recomputable census in 5,006 B, mode0444, SHA
  `ddcb54522df1bfaa7ec8eaacf5f95d3d89c9974766c73dcbfd388080764546c5`.
  Mechanism-only
  `O1C0237_R296_SIX_PAIR_NATIVE_ACTUATION_WITNESS_20260725T075720+0200.json`
  freezes ACK295, receipt296 and ACK296 in 5,854 B, mode0444, SHA
  `c888d9c256915608e18f078b655df812816e750ed3832ebd737416069c17b4b4`;
  it explicitly creates no new science boundary.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and score only the next predeclared complete block at r303,
  then continue the frozen 19-pair ladder through r503, exploit r504..511 and
  natural terminal.

## O1C-0237 r303 — first block under the six-pair/62-level field

- **Recorded:** 2026-07-25T08:20:26+02:00.
- **Boundary:** Exact r0..303 contains 304 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model/public-verification rows and 112 complete
  selector ACK→native links. The frozen analyzer admits exactly r0..303 and the
  matched O1C-0213 control prefix. Candidate and ACK source prefixes contain no
  incomplete tail or post-boundary byte.
- **Matched work:** r296..303 holds the six-pair carrier field and full/query
  order SHA
  `a53d242b8a51140ec1a47b9f6223eab30f84607eb83ad19c6df8cc78ace5508e` /
  `210b49710370d2512104a0128dbf146bc571bc5dc672d2a7e07affaf49340844`
  fixed throughout. Candidate/control C/D/P is
  `32,775/42,236/3,559,012,941` versus
  `32,775/37,070/3,942,913,612`. Candidate-minus-control is exactly
  `0/+5,166/-383,900,671`, or
  `0%/+13.935797140545%/-9.736471776395%`.
- **Frozen scoring:** Candidate RP/RD/RW/K/structural score is
  `1.58121700198/2.86680006462/1.66335554187/1.27999817671/2.12909206082`;
  static control is GREEN at
  `1.72314376077/3.47808104915/0.82198966190/2.44810817966/2.44810817966`.
  Candidate passes RP/RD and is structurally GREEN, but its canonical route is
  `STRUCTURAL_GREEN_COST_CONTENDED` because load-sensitive RW/K fail. No
  threshold or metric changed.
- **Cumulative adaptive work:** Across r200..303, candidate/control C/D/P is
  `426,060/552,443/47,468,771,549` versus
  `426,046/551,267/48,251,917,930`. Exact delta is
  `+14/+1,176/-783,146,381`, or
  `+0.003286030147%/+0.213326754549%/-1.623036792312%`.
  Relative to r295, propagation saving grows
  `399,245,710→783,146,381`, while the first fixed decision crossover changes
  from `-3,990` to a `+1,176` decision tradeoff. Both boundaries remain exact;
  r303 does not retroactively reinterpret r295.
- **Pair6 state/publication:** The first phase score
  `3790638856092/45035675` is frozen. Pair6 is not complete, so no contrast or
  seventh carrier update exists yet. ACK r303 atomically publishes generation
  2002 with complementary full/query SHA
  `30f56e13f2637adcf289ddc6647a9279911b40613de0fba6965039b032ab27cb` /
  `79bf26da3afce647c7c6345a37d39460d4f9cc8784b88afceb72059981abcca0`
  for r304; native observation is outside this boundary.
- **Classification:**
  `FIRST_SIX_PAIR_FIELD_EQUAL_CONFLICT_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  This is a prospective equal-conflict search-geometry result, not a
  simultaneous D/P pass, complete Pair6, terminal winner, Core/SAT/model, bit,
  entropy, key recovery or cross-identity result.
- **Wall scope:** Candidate/control r296..303 wall is
  `2,438,726,136/668,055,539 µs` (`+265.04841%`), and cumulative adaptive wall
  is `36,614,768,361/8,348,507,563 µs` (`+338.57861%`). Both are descriptive
  and load-confounded; no speedup is claimed.
- **Boundary integrity/artifact:** The analyzer records zero process signals,
  zero runtime writes and zero target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R303_FIRST_SIX_PAIR_FIELD_BLOCK_ANALYSIS_20260725T082019+0200.json`
  is 102,481 B, mode0444, SHA
  `dd03fbd4f09b3350afcb2af349f74c7885546e62fa84f7203e2c34a783607cb2`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and close complete Pair6 only at fixed r311, then continue
  the frozen 19-pair ladder through r503, exploit r504..511 and natural
  terminal.

## O1C-0237 r311 — seventh complete pair and 108-level bounded field

- **Recorded:** fixed analysis `2026-07-25T08:59:49+02:00`; exact carrier
  census `2026-07-25T09:01:10+02:00`.
- **Boundary:** Exact r0..311 contains 312 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model/public-verification rows and 120 complete
  selector ACK→native links. The analyzer admits exactly r0..311 and the
  matched O1C-0213 control prefix, with no incomplete or post-boundary bytes.
- **Complete Pair6 work:** r296..303 uses full/query SHA
  `a53d242b8a51140ec1a47b9f6223eab30f84607eb83ad19c6df8cc78ace5508e` /
  `210b49710370d2512104a0128dbf146bc571bc5dc672d2a7e07affaf49340844`;
  r304..311 uses
  `30f56e13f2637adcf289ddc6647a9279911b40613de0fba6965039b032ab27cb` /
  `79bf26da3afce647c7c6345a37d39460d4f9cc8784b88afceb72059981abcca0`.
  Candidate/control C/D/P is
  `65,550/92,885/6,990,428,555` versus
  `65,550/81,613/7,763,670,397`. Candidate-minus-control is exactly
  `0/+11,272/-773,241,842`, or
  `0%/+13.811525124674%/-9.959745873534%`.
- **Frozen learning signal:** Pair6 +/− scores are
  `3790638856092/45035675` and `3654799270247959/55954816625`. Their normalized
  contrast is exactly
  `1900325998364134927687/15068034168374075002673`
  (`+12.611638499949%`), rounded once by the predeclared policy to
  `126,116 ppm`.
- **Seven-pair bounded state:** Fixed `31/32` decay and seventh-phase signed
  binding leave 238/238 carriers nonzero. Positive/negative/zero counts are
  `119/119/0`, signed sum `6`, L1 `58,442,222`, extrema
  `-796,578/+585,671` and smallest nonzero magnitude `1,266`. The 238
  coordinates occupy 108 signed levels across 62 magnitudes. Canonical compact
  carrier-vector SHA is
  `b83dd4cc867ba7e453d325e5a22f17179e692c32c5089a2bb76e3bceac899ee7`.
  This is seven retained solver-derived contrasts in fixed coordinate state,
  not a candidate-indexed table or stream-length state growth.
- **Cumulative adaptive work:** Across r200..311, candidate/control C/D/P is
  `458,835/603,092/50,900,187,163` versus
  `458,821/595,810/52,072,674,715`. Exact delta is
  `+14/+7,282/-1,172,487,552`, or
  `+0.003051298873%/+1.222201708598%/-2.251636887134%`.
  Pair6 therefore deepens cumulative propagation savings while paying a
  decision overhead; the first r295 dual-axis crossover remains exact but is
  not sustained through this later prefix.
- **Publication:** ACK r311 atomically publishes generation2010 with full/query
  SHA `1745ca4a22a89da8303c62297b5173a03273c3a84d2015e0004741d61ed16e2a` /
  `a1488c7fa110d747030ebe91f602a0a70424df16db1988e2634438981c60521b`
  for r312. Native observation is outside the r311 boundary.
- **Classification:**
  `PROVEN_SEVEN_PAIR_108_SIGNED_LEVEL_SUPERPOSITION_AND_EQUAL_CONFLICT_PROPAGATION_REDUCTION_TRADEOFF`.
  This proves continued bounded-state compounding and exact search-geometry
  shift on the frozen identity. It is not a simultaneous D/P pass, terminal
  winner, Core/SAT/model, bit, entropy, key recovery, cross-identity or speedup
  result.
- **Wall scope:** Pair6 candidate/control wall is
  `4,880,835,587/1,321,776,426 µs` (`+269.26333%`), and cumulative adaptive
  wall is `39,056,877,812/9,002,228,450 µs` (`+333.85788%`). Both are
  descriptive and load-confounded; no speedup is claimed.
- **Boundary integrity/artifacts:** The analyzer records zero process signals,
  zero runtime writes and zero target/reveal reads. Boundary analysis
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R311_SEVENTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T085942+0200.json`
  is 109,147 B, mode0444, SHA
  `c2f4296ebb621beb665307cc74bfe76b989f6aa6e4258fdde76073cd2434bf49`.
  Carrier census
  `O1C0237_R311_SEVEN_PAIR_CARRIER_CENSUS_20260725T090110+0200.json`
  is 4,874 B, mode0444, SHA
  `6d78a01e5216ce4c9760248ecff2aea49e30248ca2a445adec63722033be1c54`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and score the first complete block under the seven-pair
  field only at fixed r319, then continue the 19-pair ladder through r503,
  exploit r504..511 and natural terminal.

## O1C-0237 r319 — native seven-pair field and first-block axis flip

- **Recorded:** 2026-07-25T09:41:20+02:00.
- **Boundary:** Exact r0..319 contains 320 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model/public-verification rows and 128 complete
  selector ACK→native links. The analyzer admits exactly r0..319 and the
  matched O1C-0213 control prefix. Candidate and ACK prefixes have no
  incomplete or post-boundary bytes; pre-adaptive parity remains
  8,000/8,000 with zero mismatch.
- **Native actuation:** Every receipt r312..319 reports full/query SHA
  `1745ca4a22a89da8303c62297b5173a03273c3a84d2015e0004741d61ed16e2a` /
  `a1488c7fa110d747030ebe91f602a0a70424df16db1988e2634438981c60521b`
  inside native `solver.assume()`, generations2010..2017. This closes the
  seventh-order native-actuation link without changing variables, polarities,
  query, CNF, seed or budget.
- **Matched work:** Candidate/control r312..319 C/D/P is
  `32,779/37,230/3,545,527,711` versus
  `32,774/40,962/3,411,263,280`. Candidate-minus-control is exactly
  `+5/-3,732/+134,264,431`, or
  `+0.015255995606%/-9.110883257653%/+3.935915230794%`.
  The seven-pair field therefore changes the local work geometry from Pair6's
  propagation reduction/decision cost to a decision reduction with a small
  conflict and material propagation cost.
- **Frozen scoring:** Candidate RP/RD/RW/K/structural score is
  `1.507518188734/3.442861151370/1.757984733473/1.295913264559/`
  `2.278195735000`; control is
  `1.472064901590/3.117473956153/0.836659703039/2.142224076158/`
  `2.142224076158`. Candidate structural score is `+6.347219245423%` over
  control and passes RP/RD, but its canonical route remains
  `STRUCTURAL_GREEN_COST_CONTENDED` because load-sensitive RW/K fail. Control
  is `NOT_GREEN` solely because RP misses the unchanged 1.5 gate. No metric,
  gate or threshold changed.
- **Cumulative adaptive work:** Across r200..319, candidate/control C/D/P is
  `491,614/640,322/54,445,714,874` versus
  `491,595/636,772/55,483,937,995`. Exact delta is
  `+19/+3,550/-1,038,223,121`, or
  `+0.003864970148%/+0.557499387536%/-1.871213829656%`.
  Relative to r311, decision overhead contracts `7,282→3,550` while
  propagation saving contracts `1,172,487,552→1,038,223,121`; the cumulative
  result remains mixed and cumulative propagation work remains lower.
- **Pair7 state/publication:** Pair index7 is half complete with first-phase
  polarity `-1` and frozen score
  `14806397605720064/153638651257`. No paired contrast or eighth carrier
  update exists yet. ACK r319 atomically publishes generation2018 with
  complementary full/query SHA
  `f84ef074d1fddb15252676614c2fa869a3113c7ff8783b3edb2b0037c51d012b` /
  `8b0cf7955efc9d3f9989a098f8d0622071aa7742fc6af34b8e692d594582ff67`
  for r320; native observation is outside this boundary.
- **Claim-level classification:**
  `PROVEN_SEVEN_PAIR_FIELD_NATIVE_ACTUATION_AND_FIRST_BLOCK_DECISION_REDUCTION_CONFLICT_PROPAGATION_TRADEOFF`.
  This proves exact native use and the prospective first-block search-geometry
  shift on the frozen identity. It is not complete Pair7, an eighth carrier
  mutation, simultaneous D/P gain, terminal winner, Core/SAT/model, bit,
  entropy, key recovery, cross-identity or speedup evidence.
- **Wall scope:** Candidate/control r312..319 wall is
  `2,495,843,391/589,643,317 µs` (`+323.28020%`), and cumulative adaptive wall
  is `41,552,721,203/9,591,871,767 µs` (`+333.20764%`). Both are descriptive
  and load-confounded; no causal speed claim follows.
- **Boundary integrity/artifact:** The analyzer records zero process signals,
  zero runtime writes and zero target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R319_FIRST_SEVEN_PAIR_FIELD_BLOCK_ANALYSIS_20260725T094113+0200.json`
  is 115,641 B, mode0444, SHA
  `c80c2615381b0d40483cd3cf756753a1342d9f6d1037d52e4ece6678efdedf61`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and close complete Pair7 only at fixed r327, then continue
  the frozen 19-pair ladder through r503, exploit r504..511 and natural
  terminal.

## O1C-0237 r327 — eighth complete pair and 150-level bounded field

- **Recorded:** 2026-07-25T10:29:54+02:00.
- **Boundary:** Exact r0..327 contains 328 contiguous status0 receipts and ACKs,
  zero status10/status20/core/model/public-verification rows and 136 complete
  selector ACK→native links. The analyzer admits exactly r0..327 and the
  matched O1C-0213 control prefix. Candidate and ACK prefixes contain no
  incomplete or post-boundary bytes; pre-adaptive parity remains
  8,000/8,000 with zero mismatch.
- **Native actuation:** Every receipt r320..327 reports full/query SHA
  `f84ef074d1fddb15252676614c2fa869a3113c7ff8783b3edb2b0037c51d012b` /
  `8b0cf7955efc9d3f9989a098f8d0622071aa7742fc6af34b8e692d594582ff67`
  inside native `solver.assume()`, generations2018..2025. The variable set,
  polarities, query, CNF, seed and budget remain unchanged.
- **Complementary block work:** Candidate/control r320..327 C/D/P is
  `32,771/44,413/3,665,833,554` versus
  `32,772/43,461/3,688,014,707`. Candidate-minus-control is exactly
  `-1/+952/-22,181,153`, or
  `-0.003051385329%/+2.190469616438%/-0.601438843449%`.
  Candidate RP/RD/RW/K/structural score is
  `1.572607833663/2.695419340474/1.974053935594/1.042952124423/`
  `2.058843745853`; control is
  `1.540886902548/2.720461390660/0.825510487719/2.047418698204/`
  `2.047418698204`. Both are structural GREEN. Candidate structural score is
  `+0.558022043022%` over control, but its canonical route is
  `STRUCTURAL_GREEN_COST_CONTENDED` because RW/K fail; control is `GREEN`.
  Wall-sensitive fields are not speed evidence.
- **Complete Pair7 work:** Across r312..327, candidate/control C/D/P is
  `65,550/81,643/7,211,361,265` versus
  `65,546/84,423/7,099,277,987`. Exact delta is
  `+4/-2,780/+112,083,278`, or
  `+0.006102584445%/-3.292941496985%/+1.578798269419%`.
  The complementary phase partly reverses r319's local axis mix, while the
  complete pair retains a decision advantage with small conflict and
  propagation tradeoffs.
- **Frozen learning event:** Pair7 −/+ scores are
  `14806397605720064/153638651257` and
  `1884080121922/23937883`. Exact contrast is
  `-32483142372493412114279/321950671164713610670233`
  (`-10.089478072830%`, policy-rounded `-100,895 ppm`). The unchanged `31/32`
  decay plus signed phase binding completes eight pairs.
- **Bounded field:** All 238 carriers remain nonzero. The exact field occupies
  150 signed levels / 109 absolute magnitudes, with positive/negative/zero
  counts `120/118/0`, signed sum `7`, L1 `59,418,325`, range
  `-872,580..+668,264` and smallest absolute magnitude `201`. The canonical
  compact 238-carrier JSON is 1,716 bytes with SHA
  `260b255455fde3d4bc835a7d3b344c505a79016f381d497599b1d4e05774a2c2`.
- **Cumulative adaptive work:** Across r200..327, candidate/control C/D/P is
  `524,385/684,735/58,111,548,428` versus
  `524,367/680,233/59,171,952,702`. Exact delta is
  `+18/+4,502/-1,060,404,274`, or
  `+0.003432710296%/+0.661832048724%/-1.792072469436%`.
  The cumulative propagation saving deepens relative to r319 while decision
  overhead rises modestly; the endpoint remains mixed.
- **Publication:** ACK r327 has every durability flag true and publishes for
  r328 generation2026, count238, full/query SHA
  `c6a47324b715e1f9b80bca6912f096939b2360a6071470c1d11337696b00821f` /
  `8d38cb2d6902c3f336b7f0073a6f363150e590cb7889010dff376d1bacc362cb`,
  with `order_changed=true`. Native observation is outside the fixed r327
  artifact.
- **Claim-level classification:**
  `PROVEN_EIGHT_PAIR_150_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_COMPLETE_PAIR_DECISION_REDUCTION_CONFLICT_PROPAGATION_TRADEOFF`.
  This proves continued bounded compounding, exact native actuation through the
  Pair7 boundary and a prospectively fixed complete-pair search-geometry shift
  on the frozen identity. It is not simultaneous D/P gain, terminal winner,
  Core/SAT/model, bit, entropy, key recovery, cross-identity or speedup
  evidence.
- **Wall scope:** Candidate/control r320..327 wall is
  `2,910,469,907/625,152,812 µs`; cumulative adaptive r200..327 wall is
  `44,463,191,110/10,217,024,579 µs`. Both are descriptive and
  load-confounded; no causal speed claim follows.
- **Boundary integrity/artifacts:** The analyzer records zero process signals,
  zero runtime writes and zero target/reveal reads. Analysis
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R327_EIGHTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T102954+0200.json`
  is 122,327 B, mode0444, SHA
  `2bb09d86afdd1d8a10580c3507d4d32669c0b7deeb1c79c1c5f9cef2e8152481`.
  Exact policy-state snapshot
  `O1C0237_R327_EIGHT_PAIR_POLICY_STATE_SNAPSHOT_20260725T102954+0200.json`
  is 7,457 B, mode0444, SHA
  `ba554fe920822841824beb77ca2caf60fce28143668447e6da5fdffb1116eda7`
  and byte-identical to the checkpoint bound by analysis provenance.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and score the first complete block under the
  eight-pair/150-level field only at fixed r335, then continue the frozen
  19-pair ladder through r503, exploit r504..511 and natural terminal.

## O1C-0237 r335 — first complete block under the eight-pair field

- **Recorded:** 2026-07-25T11:15:59+02:00.
- **Boundary:** Exact r0..335 contains 336 contiguous status0 receipts and
  ACKs, zero status10/status20/core/model/public-verification rows and 144
  complete selector ACK→native links. The analyzer admits exactly r0..335 and
  the matched O1C-0213 control prefix; it reads no incomplete or post-boundary
  bytes. Pre-adaptive deterministic parity remains 8,000/8,000 with zero
  mismatch.
- **Native actuation:** Every receipt r328..335 reports full/query SHA
  `c6a47324b715e1f9b80bca6912f096939b2360a6071470c1d11337696b00821f` /
  `8d38cb2d6902c3f336b7f0073a6f363150e590cb7889010dff376d1bacc362cb`
  inside native `solver.assume()`, generations2026..2033, count238. The
  variable set, polarities, query, CNF, seed and budget remain unchanged.
- **Matched block work:** Candidate/control r328..335 C/D/P is
  `32,771/43,418/3,402,332,192` versus
  `32,773/41,587/3,560,935,370`. Candidate-minus-control is exactly
  `-2/+1,831/-158,603,178`, or
  `-0.006102584445%/+4.402818188376%/-4.453975192479%`.
  This is simultaneous conflict and propagation reduction with a decision
  tradeoff.
- **Fixed score:** Candidate RP/RD/RW/K/structural score is
  `1.494121825809/2.965669833720/1.962118488157/1.072825715121/`
  `2.105011170209`; control structural/K is
  `2.214513359084/2.214513359084`. Candidate RD passes, but RP misses the
  unchanged 1.5 gate by `0.391878%`; RW/K also fail. Its canonical route is
  `NOT_GREEN`, while control is `GREEN`. Candidate structural score is
  `4.944751786%` below control. No threshold or metric changed.
- **Cumulative adaptive work:** Across r200..335, candidate/control C/D/P is
  `557,156/728,153/61,513,880,620` versus
  `557,140/721,820/62,732,888,072`. Exact delta is
  `+16/+6,333/-1,219,007,452`, or
  `+0.002871809599%/+0.877365548198%/-1.943171260665%`.
  Cumulative propagation saving deepens past 1.2 billion while decision
  overhead grows; the endpoint remains mixed.
- **Partial Pair8 state:** Eight pairs are complete before this block. The
  current Pair8 index is 8, its first phase is polarity `+1`, and frozen score
  is `3580098192922/43513025`; the complementary score is intentionally null
  until r343.
- **Publication:** ACK r335 has every durability flag true and publishes for
  r336 generation2034, count238, full/query SHA
  `fb9830b9329f712cf73a41421824e90790e893ce55268723d962aeb2ed6d8d4f` /
  `536a4cec6826ee716b07d2380ebe897056176bdd9341bad90f164c50e776dedf`,
  with `order_changed=true`. Native observation is outside this fixed r335
  artifact.
- **Claim-level classification:**
  `PROVEN_EIGHT_PAIR_FIELD_NATIVE_ACTUATION_AND_FIRST_BLOCK_CONFLICT_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  This proves exact causal actuation of the compounded field and a
  prospectively fixed search-geometry effect on the frozen full-round
  identity. It is not complete Pair8, simultaneous decision/propagation gain,
  a terminal winner, Core/SAT/model, bit, entropy, key recovery,
  cross-identity transfer or speedup evidence.
- **Wall scope:** Candidate/control r328..335 wall is
  `2,706,547,765/594,718,717 µs`. It is descriptive and load-confounded; no
  causal speed claim follows.
- **Boundary integrity/artifact:** The analyzer records zero process signals,
  zero runtime writes and zero target/reveal reads. Artifact
  `scratch/o1c0237_launchd_adaptive_assumption_actuation/`
  `O1C0237_R335_FIRST_EIGHT_PAIR_FIELD_BLOCK_ANALYSIS_20260725T111559+0200.json`
  is 128,710 B, mode0444, SHA
  `510471d7f9b9ca364438bbdb8964220450980396bf2f6665225fa2ab10c31668`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and close complete Pair8 only at fixed r343, then
  continue the frozen 19-pair ladder through r503, exploit r504..511 and
  natural terminal.

## O1C-0237 r343 — complete Pair8 preserves conflict/propagation reduction

- **Recorded:** 2026-07-25T15:19:25+02:00 from an authenticated retrospective
  exact prefix after the live arm had naturally advanced.
- **Boundary:** Exact r0..343 contains 344 contiguous status0 receipts/ACKs,
  zero status10/status20/core/model/public-verification/terminal rows and 152
  complete ACK→native links. Pre-adaptive parity remains 8,000/8,000.
- **Native actuation:** Every r336..343 receipt authenticates full/query SHA
  `fb9830b9329f712cf73a41421824e90790e893ce55268723d962aeb2ed6d8d4f` /
  `536a4cec6826ee716b07d2380ebe897056176bdd9341bad90f164c50e776dedf`,
  generations2034..2041, count238, inside `solver.assume()`.
- **Complementary block:** Candidate/control r336..343 C/D/P is
  `32,773/48,205/3,227,398,152` versus
  `32,772/45,429/3,486,523,942`, exact
  `+1/+2,776/-259,125,790`
  (`+0.003051%/+6.110634%/-7.432210%`). Candidate is `NOT_GREEN`; control is
  `GREEN`. Wall is descriptive/load-confounded.
- **Complete Pair8:** Candidate/control r328..343 is
  `65,544/91,623/6,629,730,344` versus
  `65,545/87,016/7,047,459,312`, exact
  `-1/+4,607/-417,728,968`
  (`-0.001526%/+5.294429%/-5.927370%`). The complete prospective pair
  preserves both the one-conflict and propagation reductions while adding
  decisions.
- **Exact learning event:** +/− scores
  `3580098192922/43513025` and `3370713062309/46335032` yield
  `19214042584104968779/312553886080261118229`
  (`+6.147433591394%`, policy-rounded `61,474 ppm`). ACK r343 durably
  publishes generation2042 and r344 full/query SHA
  `1307fb3999e2110b41416bb9d1c89e9156f611f906e8902496ec309189fc05a8` /
  `04a44cb27a03b9e993fbb806c482cc1be6c0aa50ef0f9a28cfcc75a7e1e287f9`.
- **Cumulative adaptive work:** r200..343 candidate/control C/D/P is
  `589,929/776,358/64,741,278,772` versus
  `589,912/767,249/66,219,412,014`, exact
  `+17/+9,109/-1,478,133,242`
  (`+0.002882%/+1.187229%/-2.232175%`).
- **Retrospective integrity:** The source checkpoint was at 374 attempts.
  Exactly 30 later complete candidate/ACK rows were excluded; zero
  post-boundary bytes were supplied to the sealed analyzer. Later checkpoint
  policy state was not imported, so no post-r327 exact carrier census is
  claimed. No runtime write, signal or target/reveal read occurred.
- **Artifact:** 133,268 B, mode0444,
  `O1C0237_R343_NINTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T151925+0200.json`,
  SHA `64e87b961cf7508ab05c6b9b1cabdc90454db83731539bbf31a3c02c8315c665`.

## O1C-0237 r351 — first native ninth-order block

- **Recorded:** 2026-07-25T15:19:25+02:00.
- **Boundary/actuation:** 352 contiguous status0 receipts/ACKs, zero
  Core/model/terminal and 160 complete links. Native r344..351 authenticates
  full/query SHA `1307fb39…05a8` / `04a44cb2…87f9`,
  generations2042..2049.
- **Matched work:** Candidate/control C/D/P is
  `32,774/52,442/3,329,837,258` versus
  `32,774/45,299/3,266,443,116`, exact
  `0/+7,143/+63,394,142`
  (`0%/+15.768560%/+1.940770%`). Candidate RP/RD pass and its structural score
  is `1.9312089114`, but RW/K leave it
  `STRUCTURAL_GREEN_COST_CONTENDED`; control RP misses and is `NOT_GREEN`.
  This is a fixed adverse block, not a threshold-changing event.
- **Cumulative:** r200..351 candidate/control C/D/P is
  `622,703/828,800/68,071,116,030` versus
  `622,686/812,548/69,485,855,130`, exact
  `+17/+16,252/-1,414,739,100`
  (`+0.002730%/+2.000128%/-2.036010%`).
- **Publication:** ACK r351 publishes generation2050 and complementary
  full/query SHA `3104d197308e18cb0dbfdb628b9961f951d1fa350ff25378395168d4bcb42305` /
  `e04733cd53551ae4b70aeeb5fd8aa263c076f8d46c5f2c4281e122c4e9cce0d9`.
- **Integrity/artifact:** Exactly 22 later candidate/ACK rows are excluded,
  zero post-boundary bytes or later policy state enter sealed analysis, and no
  runtime mutation occurs. Artifact 139,765 B, mode0444,
  `O1C0237_R351_FIRST_NINE_PAIR_FIELD_BLOCK_ANALYSIS_20260725T151925+0200.json`,
  SHA `3eca224e982a3553c2d6f3fea69ea8c8b8c07b96d0dbf45bb36be13a1dab550a`.

## O1C-0237 r359 — complete Pair9 propagation reduction

- **Recorded:** 2026-07-25T15:19:26+02:00.
- **Boundary/actuation:** 360 contiguous status0 receipts/ACKs, zero
  Core/model/terminal and 168 complete links. Native r352..359 authenticates
  full/query SHA `3104d197…42305` / `e04733cd…ce0d9`,
  generations2050..2057.
- **Complementary block:** Candidate/control C/D/P is
  `32,773/48,658/3,375,033,930` versus
  `32,772/43,265/3,644,068,143`, exact
  `+1/+5,393/-269,034,213`
  (`+0.003051%/+12.465041%/-7.382799%`). Candidate is `NOT_GREEN`; control is
  `GREEN`.
- **Complete Pair9:** Candidate/control r344..359 is
  `65,547/101,100/6,704,871,188` versus
  `65,546/88,564/6,910,511,259`, exact
  `+1/+12,536/-205,640,071`
  (`+0.001526%/+14.154736%/-2.975758%`). The complementary phase converts
  r351's propagation cost into a complete-pair propagation reduction.
- **Exact learning event:** +/− scores
  `1842913855225/26612132` and `20396690852/271591` yield
  `-42280612462203489/1043318246171029439`
  (`-4.052513470111%`, `-40,525 ppm`). ACK r359 publishes generation2058 and
  r360 full/query SHA
  `37e25d444f4b6aa0d779026ac1138514b255e55390e65dc7cbbacb84aa40a3c0` /
  `b68d8066c996a8c7fb73359cc566ebd6a197e7ecf49bb186c11c451650b7b4b4`.
- **Cumulative:** r200..359 candidate/control C/D/P is
  `655,476/877,458/71,446,149,960` versus
  `655,458/855,813/73,129,923,273`, exact
  `+18/+21,645/-1,683,773,313`
  (`+0.002746%/+2.529174%/-2.302441%`).
- **Integrity/artifact:** Exactly 14 later candidate/ACK rows are excluded,
  zero post-boundary bytes or later policy state enter sealed analysis.
  Artifact 146,274 B, mode0444,
  `O1C0237_R359_TENTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T151925+0200.json`,
  SHA `abcc6fc3d8c639a02d823bfa102ab02e4a30a52de7bb5ad060ac4e96a128fd2a`.

## O1C-0237 r367 — first native tenth-order block and 1.773B cumulative saving

- **Recorded:** 2026-07-25T15:19:26+02:00.
- **Boundary/actuation:** 368 contiguous status0 receipts/ACKs, zero
  status10/status20/Core/model/public verification/terminal and 176 complete
  links. Native r360..367 authenticates full/query SHA
  `37e25d44…a3c0` / `b68d8066…b4b4`, generations2058..2065, count238.
- **Matched work:** Candidate/control C/D/P is
  `32,779/45,364/3,386,490,891` versus
  `32,774/43,028/3,476,577,337`, exact
  `+5/+2,336/-90,086,446`
  (`+0.015256%/+5.429023%/-2.591240%`). Candidate RD passes, RP
  `1.4871077478` misses the unchanged gate and route is `NOT_GREEN`; control
  is `GREEN`. Wall remains descriptive/load-confounded.
- **Cumulative adaptive work:** r200..367 candidate/control C/D/P is
  `688,255/922,822/74,832,640,851` versus
  `688,232/898,841/76,606,500,610`, exact
  `+23/+23,981/-1,773,859,759`
  (`+0.003342%/+2.667991%/-2.315547%`). This is the deepest cumulative
  propagation saving yet, with explicit conflict and decision costs.
- **Publication:** ACK r367 publishes generation2066 and r368 full/query SHA
  `cdc94823427e7b89a3725d6eefb9e99c7a375c6f6b68411c4038d0a4ce69fd7c` /
  `6f7ddebd18c4a885a74bf0fc526231bfdc1b2d1538df969334934100cfd82416`.
- **Claim-level classification:**
  `PROVEN_TEN_PAIR_LIVING_ACTUATION_AND_1_773B_CUMULATIVE_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  This is not an exact post-r327 carrier census, simultaneous cumulative D/P
  gain, terminal winner, Core/SAT/model, bit, entropy, key recovery,
  cross-identity transfer or speedup.
- **Integrity/artifact:** Exactly six later candidate/ACK rows are excluded,
  zero post-boundary bytes or later checkpoint state enter sealed analysis,
  and zero runtime writes/signals/target reads occur. Artifact 152,743 B,
  mode0444,
  `O1C0237_R367_FIRST_TEN_PAIR_FIELD_BLOCK_ANALYSIS_20260725T151926+0200.json`,
  SHA `9c336b2c770bc2b5a94507cd80cd82cd524f937b6e9cb4202047875ed6add102`.
- **Next:** Keep controller/native PID48746/48792 untouched. Close complete
  Pair10 only at fixed r375, then continue the frozen 19-pair ladder through
  r503, exploit r504..511 and natural terminal.

## O1C-0237 r375 — complete Pair10 and 1.899B cumulative propagation saving

- **Recorded:** 2026-07-25T15:34:44+02:00.
- **Boundary:** Exact r0..375 contains 376 contiguous status0 receipts/ACKs,
  zero status10/status20/Core/model/public-verification/terminal rows and 184
  unique contiguous durable ACK→native links. Pre-adaptive parity remains
  exact; matched control remains the unchanged natural 512×status0 terminal.
- **Native complementary actuation:** Every r368..375 receipt proves full/query
  SHA `cdc94823427e7b89a3725d6eefb9e99c7a375c6f6b68411c4038d0a4ce69fd7c` /
  `6f7ddebd18c4a885a74bf0fc526231bfdc1b2d1538df969334934100cfd82416`,
  generations2066..2073, count238, inside `solver.assume()`.
- **Complementary block:** Candidate/control r368..375 C/D/P is
  `32,774/45,231/3,544,843,555` versus
  `32,770/44,853/3,670,323,553`, exact
  `+4/+378/-125,479,998`
  (`+0.012206%/+0.842753%/-3.418772%`). Candidate passes structural RP/RD
  with score `2.1164849144` but RW/K leave it
  `STRUCTURAL_GREEN_COST_CONTENDED`; control is `GREEN`.
- **Complete Pair10:** Candidate/control r360..375 C/D/P is
  `65,553/90,595/6,931,334,446` versus
  `65,544/87,881/7,146,900,890`, exact
  `+9/+2,714/-215,566,444`
  (`+0.013731%/+3.088267%/-3.016223%`). The complementary phase preserves
  the propagation reduction and narrows Pair9's decision-cost percentage.
- **Exact learning event:** +/− scores
  `2433728167055833/33339810374` and `1865097823679/22423552` yield contrast
  `-928627979323503645/14248820829663058973`
  (`-6.517226866874%`, policy-rounded `-65,172 ppm`). ACK r375 durably
  publishes generation2074 and r376 full/query SHA
  `bf06036db7c825630d72d6bb6f296d859e19faf20bfd6cf55851c0cc97332d2f` /
  `e9811b36af4e2f1218ff7b3c630040862cd676380d228db6180006d923fa8294`.
- **Cumulative adaptive work:** r200..375 candidate/control C/D/P is
  `721,029/968,053/78,377,484,406` versus
  `721,002/943,694/80,276,824,163`, exact
  `+27/+24,359/-1,899,339,757`
  (`+0.003745%/+2.581239%/-2.365988%`). This is the deepest cumulative
  propagation reduction yet; decision-overhead percentage falls relative to
  r367 while remaining positive.
- **Claim-level classification:**
  `PROVEN_ELEVEN_PAIR_LIVING_ACTUATION_AND_1_899B_CUMULATIVE_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  This is not an exact post-r327 carrier census, simultaneous cumulative D/P
  gain, terminal winner, Core/SAT/model, bit, entropy, recovery,
  cross-identity transfer or speedup.
- **Retrospective integrity:** Source/checkpoint count is 377; exactly one later
  complete candidate/ACK row (1,704/784 bytes) is excluded. Zero
  post-boundary bytes or later policy state enter sealed analysis, with zero
  signals, runtime writes or target/reveal reads.
- **Artifact:** 159,217 B, mode0444,
  `O1C0237_R375_ELEVENTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T153444+0200.json`,
  SHA `9568ef798405171ee00369e1bc26dc3e4699f7c32b1189803899f054020eb8c1`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and score the first block under the eleventh learned
  order only at fixed r383, then continue the frozen 19-pair ladder through
  r503, exploit r504..511 and natural terminal.

## O1C-0237 r383 — first eleventh-order block and exact eleven-pair census

- **Recorded:** 2026-07-25T16:10:57+02:00.
- **Boundary:** Exact non-retrospective r0..383 contains 384 contiguous status0
  receipts/ACKs, zero Core/model/terminal rows and 192 unique contiguous
  durable ACK→native links.
- **Native actuation:** Every r376..383 receipt proves full/query SHA
  `bf06036db7c825630d72d6bb6f296d859e19faf20bfd6cf55851c0cc97332d2f` /
  `e9811b36af4e2f1218ff7b3c630040862cd676380d228db6180006d923fa8294`
  inside `solver.assume()`.
- **Fixed block:** Candidate/control r376..383 C/D/P is
  `32,773/52,123/3,287,378,687` versus
  `32,776/46,489/3,571,060,172`, exact
  `-3/+5,634/-283,681,485`
  (`-0.009153%/+12.118996%/-7.943901%`). Candidate is `NOT_GREEN`; control
  is `GREEN`. This is a large propagation reduction with an explicit decision
  tradeoff, not a dual-axis win. Wall remains load-confounded.
- **Cumulative adaptive work:** r200..383 candidate/control C/D/P is
  `753,802/1,020,176/81,664,863,093` versus
  `753,778/990,183/83,847,884,335`, exact
  `+24/+29,993/-2,183,021,242`
  (`+0.003184%/+3.029036%/-2.603550%`). This is the deepest cumulative
  propagation reduction yet, with conflict and decision costs retained.
- **Exact bounded state:** The non-retrospective policy snapshot freezes all
  238/238 carriers nonzero after eleven complete pairs: 218 signed levels,
  206 magnitudes, positive/negative `114/124`, range
  `-825,084..586,217`, minimum absolute magnitude `1,042`, L1
  `57,227,466`, exact sum `12`, carrier SHA
  `946b9bff8ccc46f6ac94875f4934dabd6764337126084589041e37181fbcfa33`.
- **Publication:** ACK r383 durably publishes generation2082 and r384
  full/query SHA
  `bb8bd769207acee3bb40977a592e3f32dafe6081e91b7a12f2f9caf9ae9e7ed5` /
  `4a70c720f4ec6de3ec49da4617b2368a81512061c10f4bdefa2b6de71441e100`;
  native proof is outside this fixed boundary. The ordinary later r384 receipt
  confirms `selector_reload_status=updated`, generation2082 and exact
  full-order SHA in `solver.assume()`; this is no separate science event.
- **Claim-level classification:**
  `PROVEN_ELEVEN_PAIR_218_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_2_183B_CUMULATIVE_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  This is not key/bit recovery, entropy reduction, terminal efficacy,
  cross-identity generalization or speedup.
- **Artifacts:** Exact analysis 167,563 B, mode0444,
  `O1C0237_R383_FIRST_ELEVEN_PAIR_FIELD_BLOCK_ANALYSIS_20260725T161057+0200.json`,
  SHA `9645af1b5f5bfd1a822157f24742df52906204da144c974b0b467cdd4e5eb9f9`;
  policy snapshot 7,419 B, mode0444,
  `O1C0237_R383_ELEVEN_PAIR_POLICY_STATE_SNAPSHOT_20260725T161057+0200.json`,
  SHA `f3fefc8bfd5ad47b84d0fe5e1878c6788e6ad3455cbf51b50b5d99e10493e70d`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and close the twelfth adaptive pair only at fixed r391,
  then continue the frozen 19-pair ladder through r503, exploit r504..511 and
  natural terminal.

## O1C-0237 r391 — twelfth complete pair and 229-level bounded field

- **Recorded:** 2026-07-25T16:58:09+02:00.
- **Boundary:** Exact non-retrospective r0..391 contains 392 contiguous status0
  receipts/ACKs, zero Core/model/terminal rows and 200 unique contiguous
  durable ACK→native links.
- **Native actuation:** Every r384..391 receipt proves full/query SHA
  `bb8bd769207acee3bb40977a592e3f32dafe6081e91b7a12f2f9caf9ae9e7ed5` /
  `4a70c720f4ec6de3ec49da4617b2368a81512061c10f4bdefa2b6de71441e100`
  inside `solver.assume()`.
- **Complementary block:** Candidate/control r384..391 C/D/P is
  `32,772/50,369/3,445,365,404` versus
  `32,771/46,813/3,369,469,130`, exact
  `+1/+3,556/+75,896,274`
  (`+0.003051%/+7.596181%/+2.252470%`), route
  `STRUCTURAL_GREEN_COST_CONTENDED|NOT_GREEN`. Candidate crosses the fixed
  structural RP/RD gates but pays RW/K, decisions and propagations; wall
  remains load-confounded.
- **Complete Pair11:** Candidate/control r376..391 C/D/P is
  `65,545/102,492/6,732,744,091` versus
  `65,547/93,302/6,940,529,302`, exact
  `-2/+9,190/-207,785,211`
  (`-0.003051%/+9.849735%/-2.993795%`). The fixed complementary phase
  preserves Pair11's conflict and propagation reductions with the explicit
  decision tradeoff.
- **Exact learning event:** The immutable plus/minus scores produce contrast
  `+6.717855659758%` (policy-rounded `+67,179 ppm`), durably publishing the
  twelfth learned order.
- **Cumulative adaptive work:** r200..391 candidate/control C/D/P is
  `786,574/1,070,545/85,110,228,497` versus
  `786,549/1,036,996/87,217,353,465`, exact
  `+25/+33,549/-2,107,124,968`
  (`+0.003178%/+3.235210%/-2.415947%`). The propagation saving remains above
  2.1 billion with conflict and decision costs retained.
- **Exact bounded state:** The non-retrospective policy snapshot freezes all
  238/238 carriers nonzero after twelve complete pairs: 229 signed levels,
  223 magnitudes, positive/negative `118/120`, range
  `-815,026..629,552`, minimum absolute magnitude `5,707`, L1
  `54,596,843`, exact sum `7`, carrier SHA
  `1d1c4f56bad6818e04a0b7be61f8aa45054a05912cf60e020c57abee827586ed`.
- **Publication:** ACK r391 durably publishes generation2090 and r392
  full/query SHA
  `efc2ef7c47232b88592aa6536bd449fb08319d45a1896aa474de77120eafd96e` /
  `a9ee0185b79ec834e9f9b2f07c4ca6230ce7280baef558478fbf41e4042f1d1d`;
  native proof is outside this fixed boundary and remains pending here. The
  ordinary later r392 receipt confirms `selector_reload_status=updated`,
  expected/observed generation2090 and exact expected/observed/assumption
  full-order SHA in `solver.assume()` at status0; this is mechanism continuity,
  not a separate science boundary.
- **Claim-level classification:**
  `PROVEN_TWELVE_PAIR_229_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_COMPLETE_PAIR_CONFLICT_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  This is not terminal efficacy, Core/SAT/model, key/bit recovery, entropy
  reduction, cross-identity generalization or speedup.
- **Artifacts:** Exact analysis 174,140 B, mode0444,
  `O1C0237_R391_TWELFTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T165809+0200.json`,
  SHA `940175ef76cc65ee581a5337bdb26ab7c1f42a6c95b9d3eef3b11ab6284963d9`;
  policy snapshot 7,476 B, mode0444,
  `O1C0237_R391_TWELVE_PAIR_POLICY_STATE_SNAPSHOT_20260725T165809+0200.json`,
  SHA `a03ad3de675ac6ab6b5e8fd7b245418ec5ed63e4bd200ab1b96b96f5602cb1c3`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and score the first block under the twelfth learned order
  only at fixed r399, then continue the frozen 19-pair ladder through r503,
  exploit r504..511 and natural terminal.

## O1C-0237 r399 — adverse first block under the twelve-pair field

- **Recorded:** 2026-07-25T17:46:29+02:00.
- **Boundary:** Exact non-retrospective r0..399 contains 400 contiguous status0
  receipts/ACKs, zero Core/model/terminal rows and 208 unique contiguous
  durable ACK→native links.
- **Native actuation:** Every r392..399 receipt proves generation2090..2097
  and full/query SHA
  `efc2ef7c47232b88592aa6536bd449fb08319d45a1896aa474de77120eafd96e` /
  `a9ee0185b79ec834e9f9b2f07c4ca6230ce7280baef558478fbf41e4042f1d1d`
  inside `solver.assume()`.
- **Fixed block:** Candidate/control r392..399 C/D/P is
  `32,770/64,058/3,519,027,061` versus
  `32,771/48,349/3,346,084,997`, exact
  `-1/+15,709/+172,942,064`
  (`-0.003051%/+32.490848%/+5.168490%`), route `NOT_GREEN|GREEN`. The
  twelve-pair field saves one conflict but adds decisions and propagations in
  this phase. Wall remains load-confounded.
- **Cumulative adaptive work:** r200..399 candidate-minus-control C/D/P is
  `+24/+49,258/-1,934,182,904`
  (`+0.002929%/+4.538465%/-2.135722%`). The exact cumulative propagation
  reduction remains above 1.9 billion, with conflict and decision costs.
- **Bounded-state interpretation:** Twelve complete pairs and the r391
  238/238-nonzero, 229-level carrier field remain unchanged. Pair12 is only
  half complete: current plus score is `3639153166439/65917280`, minus score
  is null, and no pair contrast or carrier update exists yet. The adverse first
  half is therefore a valid breadcrumb, not grounds to prune the mechanism or
  revoke r391's complete-pair result.
- **Publication:** ACK r399 durably publishes generation2098 and r400
  full/query SHA
  `813c5b33790640f7e10ca7c3e0cc28691c8db6c99df2924128acf90a87c84f17` /
  `a95b873710e2d9c567ce8f80a109dd74d7bb9e66233a79c7be4febbfb392f39c`;
  native proof is outside this fixed boundary and remains pending here. The
  ordinary later r400 status0 receipt confirms
  `selector_reload_status=updated`, generation2098 and exact
  expected/observed/assumption full-order SHA
  `813c5b33790640f7e10ca7c3e0cc28691c8db6c99df2924128acf90a87c84f17`
  inside `solver.assume()`; this is continuity outside the artifact, not a new
  capsule or science boundary.
- **Claim boundary:** The strongest positive class remains
  `PROVEN_TWELVE_PAIR_229_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_COMPLETE_PAIR_CONFLICT_PROPAGATION_REDUCTION_DECISION_TRADEOFF`
  from r391. r399 adds an exact adverse first-half breadcrumb only; it proves
  no terminal efficacy, Core/SAT/model, key/bit recovery, entropy reduction,
  cross-identity generalization or speedup.
- **Artifact:** Exact analysis 180,575 B, mode0444,
  `O1C0237_R399_FIRST_TWELVE_PAIR_FIELD_BLOCK_ANALYSIS_20260725T174629+0200.json`,
  SHA `2a1fffaff5f972e3eb1049a0229a2242b48afbef67bbdd7eddc36842d8fe691d`.
  No redundant policy snapshot is created because the carrier field cannot
  update before the complementary half closes Pair12.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and close Pair12 only at fixed r407, then continue the
  frozen 19-pair ladder through r503, exploit r504..511 and natural terminal.

## O1C-0237 r407 — thirteenth complete pair and 231-level bounded field

- **Recorded:** 2026-07-25T18:28:36+02:00.
- **Boundary:** Exact non-retrospective r0..407 contains 408 contiguous status0
  receipts/ACKs, zero Core/model/terminal rows and 216 unique contiguous
  durable ACK→native links.
- **Native actuation:** Every r400..407 receipt proves generation2098..2105
  and full/query SHA
  `813c5b33790640f7e10ca7c3e0cc28691c8db6c99df2924128acf90a87c84f17` /
  `a95b873710e2d9c567ce8f80a109dd74d7bb9e66233a79c7be4febbfb392f39c`
  inside `solver.assume()`.
- **Complementary block:** Candidate-minus-control r400..407 C/D/P is
  `+6/+6,651/-148,490,625`
  (`+0.018308%/+14.731223%/-4.577439%`), route
  `NOT_GREEN|NOT_GREEN`. The complement reverses the first half's local
  propagation increase, but adds conflicts and decisions.
- **Complete Pair12:** Candidate-minus-control r392..407 C/D/P is
  `+5/+22,360/+24,451,439`
  (`+0.007629%/+23.914950%/+0.371036%`). Thus the completed pair remains
  adverse on all three work axes even though its complementary half recovers
  most of the propagation cost.
- **Exact learning event:** Plus/minus scores
  `3639153166439/65917280` and `6765056427849728/111528342429` produce
  contrast `-4.7035999911%` (policy-rounded `-47,036 ppm`), complete Pair12
  and update the bounded field to thirteen completed pairs.
- **Cumulative adaptive work:** r200..407 candidate/control C/D/P is
  `852,122/1,186,403/91,724,732,191` versus
  `852,092/1,130,494/93,807,405,720`, exact
  `+30/+55,909/-2,082,673,529`
  (`+0.003521%/+4.945537%/-2.220159%`). The cumulative propagation reduction
  remains above 2.08 billion with explicit conflict and decision costs.
- **Exact bounded state:** The non-retrospective policy snapshot freezes all
  238/238 carriers nonzero after thirteen complete pairs: 231 signed levels,
  226 magnitudes, positive/negative `116/122`, range
  `-836,592..656,915`, minimum absolute magnitude `218`, L1 `54,354,123`,
  exact sum `5`, carrier SHA
  `09ec4c13006ccd286d23dd2d953a6673d14008e193bef562b3cd2b9365468663`.
  Relative to r391, all 238 carrier coordinates change and 12 flip sign.
- **Result hierarchy:** r383 retains the maximum cumulative propagation
  advantage; r391 retains the strongest local complete-pair work gain; r407
  establishes the strongest exact bounded-state differentiation so far. The
  completed adverse pair is retained as evidence, not pruned or reswept.
- **Publication:** ACK r407 durably publishes generation2106 and r408
  full/query SHA
  `6e862112c25932cc69c8319637bb8cc17a4bb759c2f49b7d4e3936d5743e5ddf` /
  `2e9dfc74b6c11ce881d2684446b4aef1341bbf14bf5d76567381469332768778`;
  native proof is outside this fixed boundary and remains pending here. The
  ordinary later r408 status0 receipt confirms
  `selector_reload_status=updated`, generation2106 and exact
  expected/observed/assumption full-order SHA
  `6e862112c25932cc69c8319637bb8cc17a4bb759c2f49b7d4e3936d5743e5ddf`
  inside `solver.assume()`; this is continuity outside the artifact, not a new
  capsule or science boundary.
- **Claim-level classification:**
  `PROVEN_THIRTEEN_PAIR_231_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_2_083B_CUMULATIVE_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  Pair12 itself is adverse; r391 remains the strongest positive complete-pair
  work result.
  This is not terminal efficacy, Core/SAT/model, key/bit recovery, entropy
  reduction, cross-identity generalization or speedup.
- **Artifacts:** Exact analysis 187,102 B, mode0444,
  `O1C0237_R407_THIRTEENTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T182836+0200.json`,
  SHA `51a749ebbe1acad46b2228ff9964451e38d8b7d696bcc379bfbb1a226f8c9df8`;
  policy snapshot 7,478 B, mode0444,
  `O1C0237_R407_THIRTEEN_PAIR_POLICY_STATE_SNAPSHOT_20260725T182836+0200.json`,
  SHA `818c0835a5d4189be0f43f6a806925c63440c6c1736199588afbbd2b6c95e01c`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and score the first block under the thirteen-pair field
  only at fixed r415, then continue the frozen ladder through r503, exploit
  r504..511 and natural terminal.

## O1C-0237 r415 — first block under the thirteen-pair field

- **Recorded:** 2026-07-25T19:12:17+02:00.
- **Boundary:** Exact non-retrospective r0..415 contains 416 contiguous status0
  receipts/ACKs, zero status10/status20/Core/model/terminal rows and 224
  complete durable ACK→native links.
- **Native block:** Candidate/control r408..415 C/D/P is
  `32,774/47,963/3,417,505,255` versus
  `32,771/58,825/3,400,084,400`, exact
  `+3/-10,862/+17,420,855`
  (`+0.0091544353%/-18.4649383765%/+0.5123653695%`), route
  `NOT_GREEN|NOT_GREEN`. This is the strongest local decision reduction across
  adaptive r200..415, paid for by three conflicts and 17,420,855
  propagations; it changes neither route nor gate.
- **Cumulative adaptive work:** r200..415 candidate/control C/D/P is
  `884,896/1,234,366/95,142,237,446` versus
  `884,863/1,189,319/97,207,490,120`, exact
  `+33/+45,047/-2,065,252,674`
  (`+0.003729390877%/+3.787629727600%/-2.124581831555%`). The live prefix therefore
  retains more than 2.06 billion fewer propagations with explicit conflict and
  decision costs.
- **Prospective pair state:** This is only Pair13's negative-polarity half.
  Minus score is `3610095713863275/48711134008`; plus score and contrast are
  null. Thirteen pairs remain complete and the canonical carrier field is
  byte-identical to r407, SHA `09ec4c13…8663`; no redundant state snapshot is
  created.
- **Result hierarchy:** r383 retains maximum cumulative propagation advantage,
  r391 the strongest positive complete-pair work gain, and r407 the strongest
  bounded-state differentiation. r415 adds the strongest local decision
  reduction and the exact evidence that decision and propagation objectives
  can counter-rotate sharply under one learned field. It proves no terminal
  efficacy, Core/SAT/model, key/bit recovery, entropy reduction,
  cross-identity generalization or speedup.
- **Publication:** ACK r415 durably publishes generation2114 and r416
  full/query SHA
  `ff31cceae3c914244f3092cc22229243a5b66a72f1ac20c8e99bc497b571ff61` /
  `b7389c8d2667d916d8bd02df5fde328eb4466ab3eb829433589cdd6b134bd128`;
  native proof is outside this fixed boundary and remains pending here. The
  ordinary later r416 status0 receipt confirms the exact selector-sourced
  full/query order inside `solver.assume()`; ACK r416 republishes it for r417
  at generation2115. This is continuity outside the artifact, not a new
  capsule or boundary.
- **Artifact:** Exact analysis 193,491 B, mode0444,
  `O1C0237_R415_FIRST_THIRTEEN_PAIR_FIELD_BLOCK_ANALYSIS_20260725T191217+0200.json`,
  SHA `8d7281a24a1843486272baac6f2404992bfd628dfdf72cd195e776fb49486970`.
  No state snapshot is warranted because Pair13 is incomplete and the carrier
  bytes are unchanged.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and score the prospectively fixed complementary
  r416..423 block only at r423; do not prune, resweep or retune after this
  first half.

## O1C-0237 r423 — fourteenth complete pair and 237-level bounded field

- **Recorded:** 2026-07-25T19:53:15+02:00.
- **Boundary:** Exact non-retrospective r0..423 contains 424 contiguous status0
  receipts/ACKs, zero status10/status20/Core/model/terminal rows and 232
  complete durable ACK→native links. Native r416..423 consumes the exact
  selector-sourced full/query order `ff31ccea…ff61` / `b7389c8d…d128` at
  generations2114..2121.
- **Complementary block:** Candidate/control r416..423 C/D/P is
  `32,772/54,306/3,251,829,561` versus
  `32,774/57,591/3,411,245,392`, exact
  `-2/-3,285/-159,415,831`
  (`-0.006102398243%/-5.704016252539%/-4.673244304671%`). This is a direct
  three-axis native-work win, while the prospectively frozen canonical route
  remains `NOT_GREEN|NOT_GREEN`. Preserve that gate/raw-work mismatch as a
  post-run scoring breadcrumb; do not alter the live gate.
- **Complete Pair13:** Candidate/control r408..423 C/D/P is
  `65,546/102,269/6,669,334,816` versus
  `65,545/116,416/6,811,329,792`, exact
  `+1/-14,147/-141,994,976`
  (`+0.001525669387%/-12.152109675646%/-2.084688017409%`). This is the
  strongest completed-pair simultaneous decision/propagation reduction among
  fourteen pairs and the strongest pair-level decision reduction, with the
  one-conflict cost stated explicitly.
- **Frozen update:** Pair13 minus/plus scores are
  `3610095713863275/48711134008` and
  `3375592803987/60668872`. Their exact contrast is
  `-1137322527930592141373/7988528920907726878452`,
  `-14.236945740460%` (`-142,369 ppm`), closing fourteen complete pairs under
  the unchanged update rule.
- **Cumulative adaptive work:** r200..423 candidate/control C/D/P is
  `917,668/1,288,672/98,394,067,007` versus
  `917,637/1,246,910/100,618,735,512`, exact
  `+31/+41,762/-2,224,668,505`
  (`+0.003378242159%/+3.349239319598%/-2.210988335005%`). This is the new
  cumulative propagation maximum, improving r383 by `41,647,263`
  propagations while retaining explicit conflict and decision costs.
- **Exact bounded state:** The mode0444 policy snapshot freezes all 238/238
  carriers nonzero after fourteen pairs: 237 signed levels, 234 magnitudes,
  positive/negative `124/114`, range `-875,013..778,755`, minimum absolute
  magnitude `913`, L1 `61,419,400`, exact sum `2`, canonical carrier SHA
  `343d428fedb88e25c96f7b6b3f73fe5210f2cface3f8f8e157ae8c7deee0c915`.
  Relative to r407, all 238 coordinates change and 38 flip sign. This is the
  strongest bounded-state differentiation so far.
- **Result hierarchy:** r415 retains the strongest single-block decision
  reduction; r391 retains the positive complete-pair work benchmark; r423
  establishes the cumulative propagation, bounded-state differentiation and
  complete-pair decision/propagation records.
- **Publication:** ACK r423 durably publishes generation2122 and r424
  full/query SHA
  `c17a92bff40cd9ed2a97c7fe43eb4e6d2d21d819d9b3b50416f9b14938eee74a` /
  `1b7c1e68dc082282b13e69011782eb9dcbfd46ea51072e5552059a8f12a5e521`;
  native proof is outside the fixed artifact. The ordinary later r424 status0
  receipt confirms the exact selector order inside `solver.assume()` and ACK
  republishes it for r425 at generation2123. This is continuity, not a new
  capsule or boundary.
- **Claim-level classification:**
  `PROVEN_FOURTEEN_PAIR_237_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_COMPLETE_PAIR13_DECISION_PROPAGATION_REDUCTION_ONE_CONFLICT_TRADEOFF`.
  This is not terminal efficacy, Core/SAT/model, key/bit recovery, entropy
  reduction, cross-identity generalization or speedup.
- **Artifacts:** Exact analysis 199,994 B, mode0444,
  `O1C0237_R423_FOURTEENTH_COMPLETE_ADAPTIVE_PAIR_ANALYSIS_20260725T195315+0200.json`,
  SHA `bbf04032a98dd120da7c1967081d2027e12e5481052f1aeae0f3716fbe73bcfb`;
  policy snapshot 7,460 B, mode0444,
  `O1C0237_R423_FOURTEEN_PAIR_POLICY_STATE_SNAPSHOT_20260725T195315+0200.json`,
  SHA `d2af1d8dc8f0b79a05fa784267d81ab7fc27e9bdb8bf844c26b24277222caa2b`.
- **Next:** Keep controller/native PID48746/48792 untouched. Observe ordinary
  receipts read-only and score the first block under the fourteen-pair field
  at fixed r431; r439 completes Pair14. Do not retune the live gate or launch
  another science arm.
