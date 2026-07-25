# Release notes

## Post-`v0.2.0` live continuation

- O1C-0237 reached the predeclared r303 boundary without intervention.
- The first complete block under the six-pair field holds conflicts equal and
  reduces propagations by `9.73647%` with a `13.93580%` decision tradeoff.
- Across adaptive r200..303, cumulative propagation work is `1.62304%` below
  static O1 control; decisions are `0.21333%` above it. The r295 first
  cumulative dual-axis crossover remains exact but is not claimed to persist at
  every later prefix.
- The immutable 102,481-byte matched analysis has SHA-256
  `dd03fbd4f09b3350afcb2af349f74c7885546e62fa84f7203e2c34a783607cb2`.
- Pair6 subsequently completes at r311 with equal conflicts,
  `-9.95975%` propagations and a `+13.81153%` decision tradeoff. Its
  `+12.6116384999%` contrast expands the bounded field to 108 signed levels /
  62 magnitudes in the same 238 coordinates.
- The r311 analysis/census are 109,147/4,874 bytes with SHA-256
  `c2f4296ebb621beb665307cc74bfe76b989f6aa6e4258fdde76073cd2434bf49` /
  `6d78a01e5216ce4c9760248ecff2aea49e30248ca2a445adec63722033be1c54`.
- The first complete native block under that seven-pair field reaches r319:
  decisions fall `9.11088%` while conflicts rise `0.01526%` and propagations
  rise `3.93592%`. Candidate structural score is `6.34722%` above control,
  with canonical cost contention retained.
- Across adaptive r200..319, decisions are `0.55750%` above control and
  propagations `1.87121%` below it; the r311 decision overhead has contracted
  from `7,282` to `3,550`. The exact r319 artifact is 115,641 bytes with
  SHA-256
  `c80c2615381b0d40483cd3cf756753a1342d9f6d1037d52e4ece6678efdedf61`.
- Complete Pair7 reaches r327 with `-3.29294%` decisions at
  `+0.00610%` conflicts and `+1.57880%` propagations. Its exact
  `-10.0894780728%` contrast expands the bounded 238-coordinate field to 150
  signed levels / 109 magnitudes, all nonzero.
- Across adaptive r200..327, candidate-minus-control C/D/P is
  `+18/+4,502/-1,060,404,274`
  (`+0.00343%/+0.66183%/-1.79207%`). The exact r327 analysis/policy snapshot
  are 122,327/7,457 bytes with SHA-256
  `2bb09d86afdd1d8a10580c3507d4d32669c0b7deeb1c79c1c5f9cef2e8152481` /
  `ba554fe920822841824beb77ca2caf60fce28143668447e6da5fdffb1116eda7`.
- ACK r327 publishes generation2026 and the eighth-field full/query order for
  r328; native observation is outside the fixed r327 artifact.
- The first native block under that field reaches r335 with two fewer conflicts
  (`-0.00610%`) and `-4.45398%` propagations at a `+4.40282%` decision
  tradeoff. Across adaptive r200..335, cumulative propagation saving deepens to
  `1,219,007,452` (`-1.94317%`).
- The immutable 128,710-byte r335 analysis has SHA-256
  `510471d7f9b9ca364438bbdb8964220450980396bf2f6665225fa2ab10c31668`.
  At r335 Pair8 is half complete; ACK r335 publishes its complementary order
  for r336.
- Complete Pair8 r328..343 retains one fewer conflict and
  `-5.92737%` propagations at `+5.29443%` decisions. Exact contrast
  `+6.1474335914%` publishes the ninth learned order.
- The first ninth-order block r344..351 is adverse on both D/P; its
  complementary phase converts Pair9 r344..359 to `-2.97576%` propagations at
  `+14.15474%` decisions and one extra conflict. Exact contrast
  `-4.0525134701%` publishes the tenth learned order.
- Native r360..367 proves that tenth order. Across adaptive r200..367,
  propagation saving reaches `1,773,859,759` (`-2.31555%`) at
  `+0.00334%` conflicts and `+2.66799%` decisions.
- Complete Pair10 r360..375 retains `-3.01622%` propagations at
  `+3.08827%` decisions and nine extra conflicts. Exact contrast
  `-6.5172268669%` publishes the eleventh learned order. Across adaptive
  r200..375, saving reaches `1,899,339,757` propagations (`-2.36599%`).
- Immutable retrospective exact-prefix artifacts r343/r351/r359/r367/r375 are
  133,268/139,765/146,274/152,743/159,217 bytes, mode0444, with SHA-256
  `64e87b96…c665` / `3eca224e…550a` / `abcc6fc3…fd2a` /
  `9c336b2c…d102` / `9568ef79…b8c1`. They exclude all later rows before
  sealed analysis and do not import later checkpoint policy state.
- The first eleven-pair-field block r376..383 reduces conflicts by three and
  propagations by `283,681,485` (`-7.94390%`) at a `+12.11900%` decision
  tradeoff. Across adaptive r200..383, propagation saving reaches
  `2,183,021,242` (`-2.60355%`).
- r383 landed exactly on a complete checkpoint. Its byte-identical bounded
  state retains all 238 carriers in 218 signed levels / 206 magnitudes.
  Analysis/state artifacts are 167,563/7,419 bytes, mode0444, SHA-256
  `9645af1b…b9f9` / `f3fefc8b…e70d`; the canonical carrier array is
  `946b9bff…fa33`.
- ACK r383 publishes generation2082 and the complementary r384 full/query
  order `bb8bd769…e7ed5` / `4a70c720…e100`. The ordinary r384 receipt later
  confirms `updated`, generation2082 and exact full-order SHA in native
  `solver.assume()`; this is mechanism continuity, not a new science boundary.
- Native r384..391 completes Pair11. The complementary block alone is adverse
  at `+1/+3,556/+75,896,274` C/D/P, but the predeclared complete pair
  r376..391 retains two fewer conflicts and `207,785,211` fewer propagations
  (`-2.99379%`) at a `+9.84974%` decision tradeoff.
- Exact contrast `+6.7178556598%` completes the twelfth carrier update. The
  fixed 238-coordinate state now contains 229 signed levels / 223 magnitudes,
  all nonzero, with canonical carrier SHA `1d1c4f56…86ed`.
- Across adaptive r200..391, candidate-minus-control is
  `+25/+33,549/-2,107,124,968`
  (`+0.00318%/+3.23521%/-2.41595%`). The cumulative propagation advantage
  remains exact but is below the r383 maximum.
- Exact r391 analysis/state artifacts are 174,140/7,476 bytes, mode0444,
  SHA-256 `940175ef…63d9` / `a03ad3de…b1c3`. ACK r391 publishes
  generation2090 and the r392 order `efc2ef7c…d96e` / `a9ee0185…1d1d`;
  the ordinary r392 receipt confirms `updated`, generation2090 and exact
  full-order SHA in native `solver.assume()`.
- Native r392..399 proves that twelve-pair order through generations2090..2097
  and reaches 400×status0 with zero Core/model/terminal and 208 durable
  ACK→native links. Candidate/control C/D/P is
  `32,770/64,058/3,519,027,061` versus
  `32,771/48,349/3,346,084,997`: exact
  `-1/+15,709/+172,942,064`
  (`-0.003051%/+32.490848%/+5.168490%`), route `NOT_GREEN|GREEN`.
- Candidate RP `1.518767888598` passes, while RD/RW/K
  `1.957684928996/2.081603411691/0.828359983617` fail; the control passes all
  unchanged gates. This is an adverse first block with a one-conflict
  reduction, not a favorable pair result.
- Across adaptive r200..399, candidate/control C/D/P is
  `819,344/1,134,603/88,629,255,558` versus
  `819,320/1,085,345/90,563,438,462`: exact
  `+24/+49,258/-1,934,182,904`
  (`+0.002929%/+4.538465%/-2.135722%`). The r391 complete-pair/229-level
  claim remains the strongest complete-pair result.
- The narrow r399 class is
  `PROVEN_TWELVE_PAIR_FIELD_R392_R399_NATIVE_ACTUATION_AND_MIXED_ONE_CONFLICT_REDUCTION_WITH_DECISION_PROPAGATION_INCREASE`,
  explicitly subordinate to the retained r391 strongest complete-pair class.
- The artifact embeds only the twelve-pair carrier summary. Under the frozen
  update-only-on-`pair_complete` rule, `pair_complete=false` leaves the exact
  r391 229-level vector unchanged. Pair12 is only half complete with frozen
  +score `3639153166439/65917280` and null −score, so no redundant policy
  snapshot is published. The adverse first half cannot prune the precommitted
  r407 complement; earlier pairs have reversed first-half signs.
- The immutable 180,575-byte r399 analysis is mode0444 with SHA-256
  `2a1fffaff5f972e3eb1049a0229a2242b48afbef67bbdd7eddc36842d8fe691d`.
  ACK r399 publishes generation2098 and pending r400 full/query SHA
  `813c5b33…4f17` / `a95b8737…f39c`; native r400 remains pending inside the
  fixed artifact. Outside that boundary, the ordinary later r400 receipt
  reports status0, `selector_reload_status=updated`, generation2098 and identical
  expected/observed/assumption full-order SHA
  `813c5b33790640f7e10ca7c3e0cc28691c8db6c99df2924128acf90a87c84f17`.
  This confirms continuity only and creates no new capsule or boundary.
- Terminal advantage, Core/SAT/model, entropy reduction and key recovery remain
  open. The sole live arm continues unchanged to the complementary fixed r407
  boundary.

## `v0.2.0` — 2026-07-25

Living Exact Search and adaptive O1 assumption-actuation continuation, published
by David Tom FOSS.

This release extends the defensive publication with:

- the executable one-PID resident exact-search lineage and exact M242/M240
  proof-state compounding results;
- the frozen M240 memory-on/off discriminator;
- the independently enumerated exact union of `85,504` excluded complete keys;
- static assumption-order causality at the native `solver.assume()` boundary;
- O1C-0237's deterministic
  `receipt → fixed-coordinate O1 state → durable order → solver.assume()` loop;
- six completed complementary adaptive pairs in 238 fixed policy coordinates;
- the r295 complete-Pair5 result: decisions `-8.64933%` and propagations
  `-0.81719%` with a `+0.00610%` conflict tradeoff against static O1 control;
- the first fixed cumulative adaptive prefix with both decisions
  (`-0.77597%`) and propagations (`-0.90105%`) below control at
  `+0.00356%` conflicts;
- the immutable 95,988-byte r295 matched analysis, 5,006-byte complete carrier
  census and 5,854-byte mechanism-only r296 native-actuation witness; and
- a fully rewritten current README, updated claim boundary, result index,
  citation metadata and append-only science ledger.

The release does not claim wall-clock speedup: cumulative candidate wall is
`+344.97%` under unmatched concurrent load and is descriptive/confounded. It
also does not claim an attacker-valid unknown-key recovery, reduced ChaCha20
security or a practical break. The full-recovery moonshot remains open.

## `v0.1.0-prior-art` — 2026-07-20

Initial public defensive publication of the Cryptanalytic Memory Lab
(`cryptO1`) research line.

This release publishes:

- the complete isolated source tree and typed O1/O1-O composition harness;
- the synthetic exact-256 bounded-retention benchmark and result;
- full-round ChaCha20 public-relation, paired-solver and rank-transfer tooling;
- exact admissible score-bound pruning and no-good emission;
- the bounded `K=256` live projection over the 550-clause causal attic;
- complete timestamped experiment capsules through O1C-0079;
- positive, negative and mechanism-only results with machine-readable hashes;
- the additive O1C-0079 zero-call erratum, preserving all raw bytes; and
- Apache-2.0 licensing, citation metadata, claim limits and reproduction steps.

The release does not claim exact recovery of an unrestricted unknown 256-bit
ChaCha20 key or a practical break of ChaCha20. Its strongest attacker-facing
result at this point is exact safe Full-256 branch exclusion under frozen public
score-bound contracts.

The next research attempt is O1C-0080: an exact one-bit child-bound crossing
reader on fresh Page 7. O1C-0079 Page 6 / lineage 19 is consumed and must not be
replayed.
