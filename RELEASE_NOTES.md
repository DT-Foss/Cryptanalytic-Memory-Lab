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
- Native r400..407 proves the r399-published full/query order
  `813c5b33…4f17` / `a95b8737…f39c` through generations2098..2105.
  Exact non-retrospective r0..407 ends 408×status0 with zero
  Core/model/terminal and 216 complete ACK→native links. The complementary
  block candidate/control C/D/P is `32,778/51,800/3,095,476,633` versus
  `32,772/45,149/3,243,967,258`, exact
  `+6/+6,651/-148,490,625`
  (`+0.018308%/+14.731223%/-4.577439%`), route
  `NOT_GREEN|NOT_GREEN`.
- Complete Pair12 r392..407 candidate/control C/D/P is
  `65,548/115,858/6,614,503,694` versus
  `65,543/93,498/6,590,052,255`, exact
  `+5/+22,360/+24,451,439`
  (`+0.007629%/+23.914950%/+0.371036%`). Pair12 itself is adverse on all
  three C/D/P axes relative to static control: the complement reverses the
  propagation direction but does not fully erase the first-half cost.
- Exact contrast `-4.7035999911%` (`-47,036 ppm`) completes the thirteenth
  bounded update. All 238 carriers remain nonzero in 231 signed levels / 226
  magnitudes; positive/negative is `116/122`, range
  `-836,592..+656,915`, minimum magnitude `218`, L1 `54,354,123`, signed sum
  `5`, canonical carrier SHA
  `09ec4c13006ccd286d23dd2d953a6673d14008e193bef562b3cd2b9365468663`.
  Relative to r391, all 238 coordinates changed and 12 flipped sign.
- Across adaptive r200..407, candidate/control C/D/P is
  `852,122/1,186,403/91,724,732,191` versus
  `852,092/1,130,494/93,807,405,720`, exact
  `+30/+55,909/-2,082,673,529`
  (`+0.003521%/+4.945537%/-2.220159%`). r383 retains the maximum cumulative
  propagation advantage, r391 retains the strongest positive complete-pair
  result, and r407 establishes the strongest bounded-state differentiation.
- The r407 analysis/state artifacts are 187,102/7,478 bytes, mode0444, with
  SHA-256
  `51a749ebbe1acad46b2228ff9964451e38d8b7d696bcc379bfbb1a226f8c9df8` /
  `818c0835a5d4189be0f43f6a806925c63440c6c1736199588afbbd2b6c95e01c`.
  ACK r407 publishes generation2106 and full/query order
  `6e862112…e5ddf` / `2e9dfc74…8778` for r408, whose native receipt is
  pending inside the fixed r407 artifact. Outside that boundary, the ordinary
  later r408 receipt reports status0, `selector_reload_status=updated` and
  identical expected/observed/assumption generation2106 and full-order SHA
  `6e862112c25932cc69c8319637bb8cc17a4bb759c2f49b7d4e3936d5743e5ddf`.
  It confirms continuity only and creates no new capsule or science boundary.
- The tight r407 class is
  `PROVEN_THIRTEEN_PAIR_231_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_2_083B_CUMULATIVE_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  It establishes neither key/entropy recovery nor terminal efficacy, speedup
  or cross-identity generalization.
- Native r408..415 proves the thirteen-pair full/query order
  `6e862112…e5ddf` / `2e9dfc74…8778` at generations2106..2113. Exact
  non-retrospective r0..415 ends 416×status0 with zero Core/model/terminal and
  224 complete ACK→native links.
- The fixed block's candidate/control C/D/P is
  `32,774/47,963/3,417,505,255` versus
  `32,771/58,825/3,400,084,400`, exact
  `+3/-10,862/+17,420,855`
  (`+0.0091544353%/-18.4649383765%/+0.5123653695%`), route
  `NOT_GREEN|NOT_GREEN`. This is the strongest local decision reduction among
  adaptive r200..415 blocks, with explicit conflict/propagation costs; the
  frozen routing gate remains unchanged.
- Across adaptive r200..415, candidate/control C/D/P is
  `884,896/1,234,366/95,142,237,446` versus
  `884,863/1,189,319/97,207,490,120`, exact
  `+33/+45,047/-2,065,252,674`
  (`+0.003729390877%/+3.787629727600%/-2.124581831555%`).
- Pair13 is incomplete after its negative first half: minus score
  `3610095713863275/48711134008`, plus score and contrast null. The carriers
  are exactly the r407 field (`09ec4c13…8663`), so no redundant state snapshot
  is published. r383/r391/r407/r415 respectively retain the cumulative
  propagation, positive complete-pair, bounded-state and single-block decision
  distinctions.
- The immutable r415 analysis is 193,491 bytes, mode0444, SHA-256
  `8d7281a24a1843486272baac6f2404992bfd628dfdf72cd195e776fb49486970`.
  ACK r415 publishes generation2114 and r416 full/query order
  `ff31ccea…ff61` / `b7389c8d…d128`, pending inside the fixed artifact. The
  ordinary later r416 status0 receipt confirms the exact order from the
  selector in native `solver.assume()`; ACK r416 republishes it at
  generation2115 for r417. This is continuity only, not a new capsule or
  boundary.
- There is no recovery, terminal, speedup or generalization claim. The sole
  live arm continued unchanged to fixed r423.
- Native r416..423 proves the complementary full/query order
  `ff31ccea…ff61` / `b7389c8d…d128` at generations2114..2121. Exact
  non-retrospective r0..423 ends 424×status0 with zero Core/model/terminal and
  232 complete ACK→native links.
- Complement candidate/control C/D/P is
  `32,772/54,306/3,251,829,561` versus
  `32,774/57,591/3,411,245,392`: exact
  `-2/-3,285/-159,415,831`
  (`-0.0061023982%/-5.7040162525%/-4.6732443047%`), route
  `NOT_GREEN|NOT_GREEN`; walltime remains descriptive only.
- Complete Pair13 r408..423 candidate/control C/D/P is
  `65,546/102,269/6,669,334,816` versus
  `65,545/116,416/6,811,329,792`: exact
  `+1/-14,147/-141,994,976`
  (`+0.001525669387%/-12.152109675646%/-2.084688017409%`). This is the
  strongest completed-pair decision reduction and strongest simultaneous
  D/P reduction among fourteen pairs, with one explicit extra conflict.
- Frozen minus/plus scores
  `3610095713863275/48711134008` and `3375592803987/60668872` give exact
  contrast `-14.236945740460%` (`-142,369 ppm`) and complete the fourteenth
  bounded update.
- Across adaptive r200..423, candidate/control C/D/P is
  `917,668/1,288,672/98,394,067,007` versus
  `917,637/1,246,910/100,618,735,512`, exact
  `+31/+41,762/-2,224,668,505`
  (`+0.003378242159%/+3.349239319598%/-2.210988335005%`). This sets a new
  cumulative propagation maximum, `41,647,263` beyond r383, with explicit
  conflict/decision tradeoffs.
- The exact r423 state keeps all 238 carriers nonzero in 237 signed levels /
  234 magnitudes; positive/negative `124/114`, range
  `-875,013..+778,755`, minimum magnitude `913`, L1 `61,419,400`, signed sum
  `2`, canonical carrier SHA `343d428f…c915`. All 238 coordinates changed
  from r407 and 38 flipped sign, establishing the strongest bounded-state
  differentiation.
- The tight class is
  `PROVEN_FOURTEEN_PAIR_237_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_COMPLETE_PAIR13_DECISION_PROPAGATION_REDUCTION_ONE_CONFLICT_TRADEOFF`.
  r415 retains the strongest single-block decision reduction, r391 the
  positive-contrast complete-pair designation and r423 the cumulative,
  complete-pair-decision and state records.
- The r423 analysis/state artifacts are 199,994/7,460 bytes, mode0444,
  SHA-256
  `bbf04032a98dd120da7c1967081d2027e12e5481052f1aeae0f3716fbe73bcfb` /
  `d2af1d8dc8f0b79a05fa784267d81ab7fc27e9bdb8bf844c26b24277222caa2b`.
  ACK r423 publishes generation2122 and r424 full/query order
  `c17a92bf…e74a` / `1b7c1e68…e521`. Ordinary later r424 status0 confirms
  the exact selector order in native `solver.assume()` and ACK republishes it
  at generation2123; continuity only.
- No recovery, terminal, speedup or generalization claim is added. The next
  fixed boundary is r431; r439 completes Pair14.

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
