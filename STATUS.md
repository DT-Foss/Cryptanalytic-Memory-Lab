# O1 Cryptanalytic Memory Lab — Current Status

- **Last updated:** 2026-07-25T20:04:39+02:00 (`Europe/Berlin`)
- **Current live arm — O1C-0237:** O1C-0236 proved exact pre-adaptive
  deterministic parity through completed r128, then its Codex-PTY parent was
  externally terminated before r129 completed. The orphaned native closed on a
  broken pipe. This is an `IMPLEMENTATION-DEFECT`, not a scientific endpoint;
  its immutable prefix/abort capsules are `c06a60ff…`/`783d831e…`, commit
  `c2813b2`, and its archived runtime must not resume. O1C-0237 cold-restarts
  the byte-identical science under a per-user LaunchAgent with
  `LaunchOnlyOnce=true`, `KeepAlive=false`, Nice 10, one native thread, no
  GPU and private runtime. The sealed preflight/gate SHAs are
  `6ff8fa98…`/`5311d1e6…`; commits are `7136aec`, `2d86198` and `28a1077`.
  Launchd controller PID48746 has PPID1; native PID48792 is its sole child.
  The separately protected 40-hour PID39826 ended at its declared natural
  runtime horizon with no `pos_run.py` successor; it was never signalled or
  mutated. O1C-0237 has completed the full r0..199 matched prefix with
  8,000/8,000 exact deterministic equalities to O1C-0213 and zero mismatches.
  Static r192..199 is GREEN at K `2.4832030055`; ACK r199 then published the
  first receipt-derived order and native r200 proved that exact SHA inside
  `solver.assume()`. First receipt-derived O1 assumption actuation remains
  `PROVEN`. Pair0 is now complete through r215: both adaptive phases are
  structurally GREEN but canonical `STRUCTURAL_GREEN_COST_CONTENDED`, while
  their matched static-control blocks are GREEN. Across r200..215,
  candidate-minus-control conflicts/decisions/propagations are
  `+4/+1,142/+11,834,067`. Independently of walltime, the frozen O1 policy
  measured exact plus/minus reward scores
  `89166893056/801185` and `1828660107293/21625146`, yielding contrast
  `463152032640843971/3393342128763928381`
  (`+13.6488457416%`, `136,488 ppm`). It converted that receipt evidence into
  a bounded 238-carrier field with 119 values at `+136,488` and 119 at
  `-136,488`, then ACK r215 durably published the new full-order SHA
  `f12f3487…d64`; native r216 observed generation1914 and that exact SHA in
  `solver.assume()`. The first complete closed-loop learning event
  `paired evidence → bounded O1 state → changed order → native actuation` is
  therefore `PROVEN`; a cumulative adaptive performance advantage remains
  `OPEN`. The immutable r215 fixed-prefix analysis is 29,477 B / SHA
  `1700ecb5…a7c`, excludes every later byte from scoring, reads no target/reveal,
  writes no runtime file and sends no signal. Pair1 is now complete through
  r231. Its carrier-informed −/+ blocks are both structural GREEN but canonical
  `STRUCTURAL_GREEN_COST_CONTENDED`; matched static controls are GREEN. Across
  pair1, candidate-minus-control conflicts/decisions/propagations are
  `+6/+4,500/-207,159,060`, or `+0.00915%/+5.66765%/-2.69529%`.
  Frozen minus/plus rewards `787102966606/7409753` and
  `3808810550837/46056174` yield exact contrast
  `-8028605780426012183/64473296591418238705`
  (`-12.4526062802%`, `-124,526 ppm`). The policy decays Pair0's carriers by
  `31/32` and superposes the second phase, producing four exact bounded evidence
  levels: `-256,749`×55, `-7,697`×64, `+7,697`×64 and `+256,749`×55. All 238
  carriers remain nonzero and sum to zero. ACK r231 publishes the composed
  full-order SHA `d306e1c4…30ea`; native r232 reports selector `updated`,
  generation1930 and that exact SHA in `solver.assume()`. First two-pair
  holographic evidence superposition and native actuation are therefore
  `PROVEN`. Across all adaptive r200..231 work, candidate minus static control
  is now `+10` conflicts, `+5,642` decisions and `-195,324,993` propagations
  (`+0.00763%/+3.64336%/-1.28624%`): an exact decision/propagation tradeoff,
  not yet a terminal aggregate advantage. Immutable r231 analysis is 43,553 B /
  SHA `4dd2493b…f0c1`. Pair2's first block r232..239, driven by that composed
  field, now shows a larger work shift against static control: identical
  `32,773` conflicts, `+1,736` decisions (`+4.23518%`) and
  `-424,403,814` propagations (`-10.82887%`). Its frozen canonical route is
  `NOT_GREEN` because RP `1.4721485286` misses the predeclared 1.5 guard while
  RD passes; no metric is changed post hoc. Across adaptive r200..239,
  candidate minus control is now `+10` conflicts, `+7,378` decisions and
  `-619,728,807` propagations
  (`+0.00610%/+3.76723%/-3.24382%`). This is a strong propagation reduction
  with a decision tradeoff. Pair2 is now complete through r247:
  candidate-minus-control C/D/P is
  `+1/+3,059/-406,155,373`
  (`+0.00153%/+3.99953%/-5.30900%`). Exact plus/minus rewards
  `7227739910844941/84348574623` and `281319769975/2569446` yield contrast
  `-839049000764696937/6881439566231067613`
  (`-12.1929284227%`, `-121,929 ppm`). Fixed decay and third-phase
  superposition expand the bounded state to eight exact nonzero levels:
  `-370,655`×33, `-129,385`×31, `-126,797`×22, `-114,473`×29,
  `+114,473`×33, `+126,797`×26, `+129,385`×35 and `+370,655`×29.
  ACK r247 publishes composed SHA `b7bebd29…76eb2`; native r248 reports
  selector `updated`, generation1946 and exactly that SHA in `solver.assume()`.
  Three-pair/eight-level holographic evidence superposition and native actuation
  are therefore `PROVEN`. Across adaptive r200..247, candidate minus control is
  `+11/+8,701/-601,480,366`
  (`+0.00559%/+3.76111%/-2.63391%`), still an exact work tradeoff rather than a
  terminal winner. Immutable r247 analysis is 56,646 B / SHA
  `32470ce7…4578`. The first complete block under that three-pair/eight-level
  field is now sealed at r255. Candidate/control C/D/P is
  `32,772/42,078/3,774,094,965` versus
  `32,772/43,617/3,768,168,634`: exact delta
  `0/-1,539/+5,926,331`, or `0%/-3.52844%/+0.15727%`. Thus the learned field
  removes decisions with almost-flat propagation work in this block. Candidate
  RP/RD and structural score are `1.6274757001/3.1205265960/2.2535707680`;
  structural score is `+6.69765%` over control `2.1121090804`. The canonical
  route remains `STRUCTURAL_GREEN_COST_CONTENDED` solely because load-sensitive
  RW/K fail; no threshold changed. Across adaptive r200..255, candidate minus
  control is `+11/+7,162/-595,554,035`
  (`+0.00480%/+2.60476%/-2.23857%`). This is
  `FIRST_THREE_PAIR_FIELD_DECISION_REDUCTION_NEAR_FLAT_PROPAGATION_TRADEOFF`,
  not yet the complete Pair3 or a terminal winner. ACK r255 durably publishes
  complementary full/query SHA `d4b7daa4…6f42` / `c2e73099…6d66` for r256;
  native observation is outside the r255 boundary. Immutable r255 analysis is
  63,069 B / SHA `68002276…261b`. Pair3 is now complete through r263. Across
  r248..263, candidate/control C/D/P is
  `65,546/85,077/7,357,129,434` versus
  `65,546/92,180/7,377,673,172`: exact delta
  `0/-7,103/-20,543,738`, or `0%/-7.70558%/-0.27846%`. This is the first
  complete adaptive pair with simultaneous decision and propagation reduction
  at identical conflicts. The complementary r256..263 block alone is
  `0/-5,564/-26,470,069` (`0%/-11.45728%/-0.73334%`) and has structural score
  `2.1143313412`, `+7.80192%` over control. Exact −/+ reward scores
  `249698205607680/2647927973` and `15305847354/184393` yield contrast
  `-306323325971794711/4809521254763420649`
  (`-6.3691022400%`, `-63,691 ppm`). Fixed decay and fourth-phase superposition
  expand the bounded field to 16 exact nonzero levels spanning
  `±47,205` through `±422,763`; all 238 carriers remain nonzero. ACK r263
  publishes full/query SHA `7cdb6aa6…76b7` / `ec2e12d0…09f4`; native r264
  reports selector `updated`, generation1962 and exactly that SHA in
  `solver.assume()`. Across adaptive r200..263, candidate minus control is
  `+11/+1,598/-622,024,104`
  (`+0.00420%/+0.49394%/-2.05875%`): the decision overhead has nearly
  collapsed while the propagation reduction deepened. This is
  `PROVEN_FIRST_COMPLETE_ADAPTIVE_PAIR_STRUCTURAL_WORK_ADVANTAGE_AND_FOUR_PAIR_16_LEVEL_ACTUATION`;
  terminal aggregate advantage, Core/SAT/model, bit and key recovery remain
  `OPEN`. Immutable r263 analysis is 69,702 B / SHA `efa67db5…2b1e`.
  The first complete block under that four-pair/16-level field is now sealed at
  r271. Candidate/control C/D/P is
  `32,774/44,014/3,767,094,264` versus
  `32,775/45,078/3,516,723,249`: exact delta
  `-1/-1,064/+250,371,015`, or
  `-0.00305%/-2.36035%/+7.11944%`. The learned field reduces conflicts and
  decisions but spends more propagations in this block. Candidate structural
  score `2.2566762658` is `+2.83350%` over control `2.1944951566`;
  candidate is structural GREEN but canonical
  `STRUCTURAL_GREEN_COST_CONTENDED`, while control is `NOT_GREEN` solely at
  the unchanged RP gate. No threshold changed. Across adaptive r200..271,
  candidate minus control is `+10/+534/-371,653,089`
  (`+0.00339%/+0.14487%/-1.10183%`). This is
  `FOUR_PAIR_FIELD_CONFLICT_DECISION_REDUCTION_PROPAGATION_TRADEOFF`, not yet
  complete Pair4 or a terminal winner. ACK r271 publishes complementary
  full/query SHA `4ff95f12…5821` / `db878c3e…069e` for r272; native observation
  is outside the r271 boundary. Immutable r271 analysis is 76,222 B / SHA
  `0773ce75…770f`. Pair4 is now complete through r279. Across r264..279,
  candidate/control C/D/P is `65,546/90,435/7,169,999,110` versus
  `65,547/87,061/6,888,326,591`: exact candidate-minus-control
  `-1/+3,374/+281,672,519`, or
  `-0.00153%/+3.87544%/+4.08913%`. This pair is a local work disadvantage;
  it neither erases Pair3's exact work advantage nor supports a terminal
  aggregate winner. Exact +/− rewards
  `456997647607808/4832908683` and `3581262512280/47461921` yield contrast
  `547758944530902018991/4874737617456003550801`
  (`+11.2366856950%`, `112,367 ppm`). Fixed `31/32` decay and fifth-phase
  superposition expand the bounded state to 32 exact nonzero levels spanning
  `±52,643` through `±521,919`; all 238 carriers remain nonzero, with
  117 positive, 121 negative, L1 `46,782,602` and signed sum `6`. ACK r279
  publishes full/query SHA `8dacd263…bfc5` / `abacd1b6…fdca` at
  generation1978; native r280 reports selector `updated`, generation1978,
  count238 and exactly that full SHA in `solver.assume()`. Five-pair/32-level
  holographic evidence superposition and native actuation are therefore
  `PROVEN`. Across adaptive r200..279, candidate minus control is
  `+10/+4,972/-340,351,585`
  (`+0.00305%/+1.21096%/-0.91734%`), still a mixed aggregate work tradeoff.
  Classification is
  `PROVEN_FIVE_PAIR_32_LEVEL_HOLOGRAPHIC_SUPERPOSITION_AND_NATIVE_ACTUATION`;
  terminal aggregate advantage, Core/SAT/model, bit and key recovery remain
  `OPEN`. Immutable r279 analysis is 82,894 B / SHA `14db3a34…ec5c`.
  The first complete block under that five-pair/32-level field is now sealed at
  r287. Candidate/control C/D/P is
  `32,775/40,550/3,761,586,697` versus
  `32,775/44,521/3,845,275,892`: exact delta
  `0/-3,971/-83,689,195`, or
  `0%/-8.91939%/-2.17642%`. This is simultaneous decision and propagation
  reduction at identical conflicts. Candidate structural score
  `2.2464525487` is `+0.13939%` over control `2.2433255079`; the candidate is
  structural GREEN but canonical `STRUCTURAL_GREEN_COST_CONTENDED` solely
  because load-sensitive RW/K fail, while control is GREEN. Across adaptive
  r200..287, candidate/control C/D/P is
  `360,508/456,104/40,523,288,673` versus
  `360,498/455,103/40,947,329,453`: cumulative delta
  `+10/+1,001/-424,040,780`
  (`+0.00277%/+0.21995%/-1.03558%`). Thus the decision overhead contracts
  `4,972→1,001` while the cumulative propagation saving deepens. Pair5's
  exact −score `1926882722258/20563353` is frozen. ACK r287 publishes
  complementary full/query SHA `033d4365…00ab` / `25877111…1b19` at
  generation1986 for r288; native observation is outside the r287 boundary.
  Classification is
  `FIRST_FIVE_PAIR_FIELD_EQUAL_CONFLICT_DECISION_PROPAGATION_REDUCTION`;
  immutable r287 analysis is 89,325 B / SHA `98d60302…9967`. Pair5 is now
  complete through r295. Across r280..295, candidate/control C/D/P is
  `65,552/94,653/7,148,056,632` versus
  `65,548/103,615/7,206,950,757`: exact delta
  `+4/-8,962/-58,894,125`, or
  `+0.00610%/-8.64933%/-0.81719%`. Thus the complete pair retains the r287
  dual-axis reduction with only four additional conflicts across 16 windows.
  Exact −/+ reward scores `1926882722258/20563353` and
  `1755245234299/27319317` yield contrast
  `-5515797518910404413/29578282421882434111`
  (`-18.6481332494%`, `-186,481 ppm`). Fixed `31/32` decay and sixth-phase
  binding produce 62 occupied signed carrier levels across 32 magnitudes,
  spanning `±18,129` through `±692,090`; all 238 carriers remain nonzero, with
  126 positive, 112 negative, L1 `56,945,052` and signed sum `6`. Across the
  full adaptive r200..295 prefix, candidate/control C/D/P is
  `393,285/510,207/43,909,758,608` versus
  `393,271/514,197/44,309,004,318`: cumulative delta
  `+14/-3,990/-399,245,710`
  (`+0.00356%/-0.77597%/-0.90105%`). This is the first fixed cumulative
  adaptive prefix with both decision and propagation work below static O1
  control at near-identical conflicts; it is not a terminal or recovery claim.
  Cumulative wall is `+344.97%` under unmatched concurrent load, remains
  descriptive/confounded and does not support a speedup claim.
  ACK r295 atomically publishes generation1994 and full/query SHA
  `a53d242b…508e` / `210b4971…844`. Outside the exact boundary, native r296
  then naturally reports selector `updated`, expected/observed generation1994,
  count238 and the identical full SHA in `solver.assume()`; ACK r296 republishes
  it unchanged at generation1995. The ledger claim-level classification is
  `PROVEN_SIX_PAIR_62_SIGNED_LEVEL_SUPERPOSITION_AND_FIRST_CUMULATIVE_DECISION_PROPAGATION_CROSSOVER`.
  Immutable r295 analysis is 95,988 B, mode0444, SHA `abb4eff6…f9e2`;
  its complete carrier census is 5,006 B, mode0444, SHA `ddcb5452…46c5`;
  the r296 mechanism-only native witness is 5,854 B, mode0444, SHA
  `c888d9c2…b4b4`.
  The first complete block under that six-pair field is now fixed through r303.
  At exactly equal `32,775` conflicts, candidate/control D/P is
  `42,236/3,559,012,941` versus `37,070/3,942,913,612`: exact delta
  `+5,166/-383,900,671`
  (`+13.93580%/-9.73647%`). This is a large propagation reduction with a
  decision tradeoff, not another dual-axis pass. Across adaptive r200..303,
  cumulative C/D/P is
  `426,060/552,443/47,468,771,549` versus
  `426,046/551,267/48,251,917,930`: delta
  `+14/+1,176/-783,146,381`
  (`+0.00329%/+0.21333%/-1.62304%`). Thus r295 remains the first fixed
  cumulative dual-axis crossover, but its decision advantage does not persist
  through r303; cumulative propagation savings increase. The immutable r303
  analysis is 102,481 B, mode0444, SHA `dd03fbd4…07cb2`, and records zero
  signals, runtime writes or target/reveal reads. Complete Pair6 is now fixed
  through r311. At equal `65,550` conflicts, candidate/control D/P is
  `92,885/6,990,428,555` versus `81,613/7,763,670,397`: exact delta
  `+11,272/-773,241,842`
  (`+13.81153%/-9.95975%`). Exact +/− reward contrast is
  `+12.6116384999%` (`126,116 ppm`). The unchanged `31/32` decay/binding rule
  turns seven pair contrasts into 108 exact signed levels / 62 magnitudes in
  the same 238 coordinates; all remain nonzero, positive/negative is `119/119`,
  L1 is `58,442,222`, and the range is `-796,578..+585,671`. Across adaptive
  r200..311, cumulative C/D/P is
  `458,835/603,092/50,900,187,163` versus
  `458,821/595,810/52,072,674,715`: delta
  `+14/+7,282/-1,172,487,552`
  (`+0.00305%/+1.22220%/-2.25164%`). Immutable r311 analysis/census are
  109,147/4,874 B, mode0444, SHA `c2f4296e…bf49` / `6d78a01e…1c54`.
  ACK r311 publishes generation2010 and full/query SHA `1745ca4a…6e2a` /
  `a1488c7f…521b` for r312; native r312 then consumes it, and every receipt
  through r319 proves the same seven-pair field inside `solver.assume()`.
  The first complete block under that field is now fixed through r319.
  Candidate/control C/D/P is
  `32,779/37,230/3,545,527,711` versus
  `32,774/40,962/3,411,263,280`: exact delta
  `+5/-3,732/+134,264,431`
  (`+0.01526%/-9.11088%/+3.93592%`). Candidate RP/RD pass; structural score
  `2.2781957350` is `+6.34722%` over control `2.1422240762`, while canonical
  route is `STRUCTURAL_GREEN_COST_CONTENDED` versus control `NOT_GREEN`.
  Across adaptive r200..319, cumulative C/D/P delta is
  `+19/+3,550/-1,038,223,121`
  (`+0.00386%/+0.55750%/-1.87121%`). Thus the new state flips the local
  benefit from Pair6's propagation axis to decisions while cumulative
  propagation work stays lower. Complete Pair7 is now fixed through r327.
  Its complementary r320..327 block shifts C/D/P by
  `-1/+952/-22,181,153`
  (`-0.00305%/+2.19047%/-0.60144%`); both candidate and control are structural
  GREEN, while the candidate's canonical route remains cost-contended only by
  load-sensitive RW/K. Across complete Pair7 r312..327, candidate/control
  C/D/P is
  `65,550/81,643/7,211,361,265` versus
  `65,546/84,423/7,099,277,987`: delta
  `+4/-2,780/+112,083,278`
  (`+0.00610%/-3.29294%/+1.57880%`). The exact Pair7 contrast is
  `-32483142372493412114279/321950671164713610670233`
  (`-10.0894780728%`, `-100,895 ppm`). Eighth-phase binding expands the fixed
  238-coordinate field to 150 signed levels / 109 magnitudes, all nonzero,
  positive/negative `120/118`, range `-872,580..+668,264`, smallest magnitude
  `201`, L1 `59,418,325`, signed sum `7`. Across adaptive r200..327,
  candidate/control C/D/P is
  `524,385/684,735/58,111,548,428` versus
  `524,367/680,233/59,171,952,702`: delta
  `+18/+4,502/-1,060,404,274`
  (`+0.00343%/+0.66183%/-1.79207%`). Claim-level classification advances to
  `PROVEN_EIGHT_PAIR_150_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_COMPLETE_PAIR_DECISION_REDUCTION_CONFLICT_PROPAGATION_TRADEOFF`.
  Immutable r327 analysis/policy snapshot are 122,327/7,457 B, mode0444, SHA
  `2bb09d86…2481` / `ba554fe9…eda7`, with zero signals, runtime writes or
  target/reveal reads. ACK r327 publishes generation2026 and full/query SHA
  `c6a47324…0821f` / `8d38cb2d…62cb`; native observation is outside this
  fixed artifact. The first complete block under that eight-pair field is now
  fixed through r335 and proves native use of the published order throughout
  r328..335. Candidate/control C/D/P is
  `32,771/43,418/3,402,332,192` versus
  `32,773/41,587/3,560,935,370`: delta
  `-2/+1,831/-158,603,178`
  (`-0.00610%/+4.40282%/-4.45398%`). Candidate RD passes but RP
  `1.4941218258` narrowly misses the unchanged 1.5 gate; route is
  `NOT_GREEN` versus control `GREEN`. Across adaptive r200..335,
  candidate/control C/D/P is
  `557,156/728,153/61,513,880,620` versus
  `557,140/721,820/62,732,888,072`: delta
  `+16/+6,333/-1,219,007,452`
  (`+0.00287%/+0.87737%/-1.94317%`). Pair8's first-phase score
  `3580098192922/43513025` is frozen. ACK r335 publishes generation2034 and
  complementary full/query SHA `fb9830b9…d8d4f` / `536a4cec…dedf` for r336;
  native observation is outside the fixed artifact. Claim-level
  classification is
  `PROVEN_EIGHT_PAIR_FIELD_NATIVE_ACTUATION_AND_FIRST_BLOCK_CONFLICT_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  Immutable r335 analysis is 128,710 B, mode0444, SHA
  `510471d7…1668`, with zero signals, runtime writes or target/reveal reads.
  Five later fixed boundaries are now frozen as authenticated retrospective
  exact prefixes; the sealed analyzer received zero post-boundary bytes and
  no later checkpoint policy state. Complete Pair8 r328..343 changes C/D/P by
  `-1/+4,607/-417,728,968`
  (`-0.00153%/+5.29443%/-5.92737%`) with exact contrast
  `+6.1474335914%`. The first ninth-order block r344..351 is adverse at
  `0/+7,143/+63,394,142`; complete Pair9 r344..359 then changes C/D/P by
  `+1/+12,536/-205,640,071`
  (`+0.00153%/+14.15474%/-2.97576%`) with exact contrast
  `-4.0525134701%`. Native r360..367 proves the resulting tenth learned order
  and changes C/D/P by `+5/+2,336/-90,086,446`
  (`+0.01526%/+5.42902%/-2.59124%`).
  Complete Pair10 r360..375 then changes C/D/P by
  `+9/+2,714/-215,566,444`
  (`+0.01373%/+3.08827%/-3.01622%`) with exact contrast
  `-6.5172268669%`. Across adaptive r200..375, candidate/control C/D/P is
  `721,029/968,053/78,377,484,406` versus
  `721,002/943,694/80,276,824,163`: delta
  `+27/+24,359/-1,899,339,757`
  (`+0.00374%/+2.58124%/-2.36599%`). The exact claim class is
  `PROVEN_ELEVEN_PAIR_LIVING_ACTUATION_AND_1_899B_CUMULATIVE_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  r343/r351/r359/r367/r375 artifact SHAs are
  `64e87b96…c665` / `3eca224e…550a` / `abcc6fc3…fd2a` /
  `9c336b2c…d102` / `9568ef79…b8c1`; all are mode0444 and record zero
  signals, runtime writes or target/reveal reads. Those retrospective prefixes
  intentionally claim no later policy-state census.
- **r383 boundary:** r383 landed exactly on checkpoint attempt_count384,
  so the full eleven-pair bounded state is again frozen byte-for-byte rather
  than projected retrospectively. All 238 carriers remain nonzero in 218 signed
  levels / 206 magnitudes; positive/negative is `114/124`, range
  `-825,084..+586,217`, minimum magnitude `1,042`, L1 `57,227,466`, signed
  sum `12`, canonical carrier SHA `946b9bff…fa33`. Native r376..383 proves
  full/query SHA `bf06036d…32d2f` / `e9811b36…a8294`; block candidate/control
  C/D/P is `32,773/52,123/3,287,378,687` versus
  `32,776/46,489/3,571,060,172`, exact
  `-3/+5,634/-283,681,485`
  (`-0.00915%/+12.11900%/-7.94390%`). Across adaptive r200..383, delta is
  `+24/+29,993/-2,183,021,242`
  (`+0.00318%/+3.02904%/-2.60355%`). Exact analysis/state artifacts are
  167,563/7,419 B, mode0444, SHA `9645af1b…b9f9` / `f3fefc8b…e70d`.
  ACK r383 publishes generation2082 and r384 full/query SHA
  `bb8bd769…e7ed5` / `4a70c720…e100`. Native proof is outside the fixed
  r383 artifact, and the ordinary later r384 receipt now confirms `updated`,
  generation2082 and exact full-order SHA `bb8bd769…e7ed5` inside
  `solver.assume()` without opening a new science boundary. Classification is
  `PROVEN_ELEVEN_PAIR_218_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_2_183B_CUMULATIVE_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  The complementary r391 boundary below now supersedes this resume point.
- **r391 complete-pair boundary (strongest complete-pair claim):** r391 landed exactly on checkpoint
  attempt_count392 and closes complete Pair11, the twelfth adaptive pair.
  Endpoint is 392×status0 with zero Core/model/terminal and 200 complete
  ACK→native links. Native r384..391 proves full/query SHA
  `bb8bd769…e7ed5` / `4a70c720…e100`. Its complementary block alone changes
  candidate-minus-control C/D/P by `+1/+3,556/+75,896,274`
  (`+0.00305%/+7.59618%/+2.25247%`), route
  `STRUCTURAL_GREEN_COST_CONTENDED|NOT_GREEN`. Across complete Pair11
  r376..391, candidate/control is
  `65,545/102,492/6,732,744,091` versus
  `65,547/93,302/6,940,529,302`, exact
  `-2/+9,190/-207,785,211`
  (`-0.00305%/+9.84974%/-2.99379%`). Exact contrast is
  `+6.7178556598%` (`67,179 ppm`).
  Across adaptive r200..391, candidate/control is
  `786,574/1,070,545/85,110,228,497` versus
  `786,549/1,036,996/87,217,353,465`, delta
  `+25/+33,549/-2,107,124,968`
  (`+0.00318%/+3.23521%/-2.41595%`). The exact twelve-pair state keeps all
  238 carriers nonzero in 229 signed levels / 223 magnitudes; positive/negative
  is `118/120`, range `-815,026..+629,552`, minimum magnitude `5,707`, L1
  `54,596,843`, sum `7`, canonical carrier SHA `1d1c4f56…86ed`.
  Analysis/state artifacts are 174,140/7,476 B, mode0444, SHA
  `940175ef…63d9` / `a03ad3de…b1c3`. ACK r391 publishes generation2090 and
  r392 full/query SHA `efc2ef7c…d96e` / `a9ee0185…1d1d`. Native proof is
  outside this fixed boundary; the ordinary later r392 receipt confirms
  `updated`, generation2090 and exact full-order SHA inside `solver.assume()`
  without opening a new science boundary. Classification is
  `PROVEN_TWELVE_PAIR_229_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_COMPLETE_PAIR_CONFLICT_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  The r399 boundary below supersedes this resume point without weakening the
  r391 complete-pair/229-level claim.
- **r399 first-block boundary:** Exact non-retrospective r0..399 ends 400×status0
  with zero Core/model/terminal and 208 complete durable ACK→native links.
  Native r392..399 proves full/query SHA `efc2ef7c…d96e` /
  `a9ee0185…1d1d`, generations2090..2097. Candidate/control block C/D/P is
  `32,770/64,058/3,519,027,061` versus
  `32,771/48,349/3,346,084,997`, exact
  `-1/+15,709/+172,942,064`
  (`-0.003051%/+32.490848%/+5.168490%`), route `NOT_GREEN|GREEN`.
  Candidate RP/RD/RW/K is
  `1.518767888598/1.957684928996/2.081603411691/0.828359983617`: only RP
  passes, while the control passes all unchanged gates. Across adaptive
  r200..399, candidate/control C/D/P is
  `819,344/1,134,603/88,629,255,558` versus
  `819,320/1,085,345/90,563,438,462`, exact
  `+24/+49,258/-1,934,182,904`
  (`+0.002929%/+4.538465%/-2.135722%`).
  The artifact embeds only the twelve-pair carrier summary. Under the frozen
  update-only-on-`pair_complete` rule, `pair_complete=false` leaves the exact
  r391 229-level vector unchanged. Pair12 is only half complete with +score
  `3639153166439/65917280` and null −score, so no redundant policy snapshot is
  published. The adverse first half cannot prune the precommitted r407
  complement because earlier pairs reversed first-half signs. The 180,575-byte
  mode0444 artifact SHA is
  `2a1fffaff5f972e3eb1049a0229a2242b48afbef67bbdd7eddc36842d8fe691d`.
  ACK r399 publishes generation2098 and pending r400 full/query SHA
  `813c5b33…4f17` / `a95b8737…f39c`; native r400 is pending inside this fixed
  artifact. Outside that boundary, the ordinary later r400 receipt reports
  status0, `selector_reload_status=updated`, generation2098 and identical
  expected/observed/assumption full-order SHA
  `813c5b33790640f7e10ca7c3e0cc28691c8db6c99df2924128acf90a87c84f17`;
  it confirms continuity only and creates no new capsule or boundary.
  Classification is
  `PROVEN_TWELVE_PAIR_FIELD_R392_R399_NATIVE_ACTUATION_AND_MIXED_ONE_CONFLICT_REDUCTION_WITH_DECISION_PROPAGATION_INCREASE`,
  explicitly subordinate to the retained r391 strongest complete-pair class.
  The complete r407 boundary below supersedes this resume point without
  weakening the narrow r399 native-actuation claim.
- **r407 complete-pair boundary (strongest bounded-state differentiation):** Exact
  non-retrospective r0..407 ends 408×status0 with zero Core/model/terminal and
  216 complete durable ACK→native links. Native r400..407 proves full/query
  SHA `813c5b33…4f17` / `a95b8737…f39c` at generations2098..2105.
  Complementary-block candidate/control C/D/P is
  `32,778/51,800/3,095,476,633` versus
  `32,772/45,149/3,243,967,258`, exact
  `+6/+6,651/-148,490,625`
  (`+0.018308%/+14.731223%/-4.577439%`), route
  `NOT_GREEN|NOT_GREEN`.
  Complete Pair12 r392..407 candidate/control C/D/P is
  `65,548/115,858/6,614,503,694` versus
  `65,543/93,498/6,590,052,255`, exact
  `+5/+22,360/+24,451,439`
  (`+0.007629%/+23.914950%/+0.371036%`). Pair12 itself is adverse on all
  three C/D/P axes relative to static control: the complementary half reverses
  propagation direction but does not fully erase the first-half cost. Exact
  contrast `-4.7035999911%` (`-47,036 ppm`) completes Pair12 and raises
  `completed_pairs` to 13.
  The byte-identical checkpoint state keeps all 238 carriers nonzero in 231
  signed levels / 226 magnitudes; positive/negative is `116/122`, range
  `-836,592..+656,915`, minimum magnitude `218`, L1 `54,354,123`, signed sum
  `5`, canonical carrier SHA
  `09ec4c13006ccd286d23dd2d953a6673d14008e193bef562b3cd2b9365468663`.
  Relative to r391, all 238 coordinates changed and 12 flipped sign.
  Across adaptive r200..407, candidate/control C/D/P is
  `852,122/1,186,403/91,724,732,191` versus
  `852,092/1,130,494/93,807,405,720`, exact
  `+30/+55,909/-2,082,673,529`
  (`+0.003521%/+4.945537%/-2.220159%`). r383 retains the maximum cumulative
  propagation advantage and r391 retains the strongest positive complete-pair
  result; r407 is the strongest bounded-state differentiation.
  Analysis/state artifacts are 187,102/7,478 B, mode0444, SHA
  `51a749ebbe1acad46b2228ff9964451e38d8b7d696bcc379bfbb1a226f8c9df8` /
  `818c0835a5d4189be0f43f6a806925c63440c6c1736199588afbbd2b6c95e01c`.
  ACK r407 publishes generation2106 and full/query SHA
  `6e862112…e5ddf` / `2e9dfc74…8778` for r408, whose native receipt is
  pending inside the fixed r407 artifact. Outside that boundary, the ordinary
  later r408 receipt reports status0, `selector_reload_status=updated` and
  identical expected/observed/assumption generation2106 and full-order SHA
  `6e862112c25932cc69c8319637bb8cc17a4bb759c2f49b7d4e3936d5743e5ddf`;
  it confirms continuity only and creates no new capsule or science boundary.
  Classification is
  `PROVEN_THIRTEEN_PAIR_231_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_2_083B_CUMULATIVE_PROPAGATION_REDUCTION_DECISION_TRADEOFF`.
  This is not a key/entropy/recovery, terminal, speedup or cross-identity
  generalization claim.
- **r415 boundary (retained strongest single-block decision reduction):** Exact
  non-retrospective r0..415 ends 416×status0 with zero Core/model/terminal and
  224 complete durable ACK→native links. Native r408..415 proves full/query
  SHA `6e862112…e5ddf` / `2e9dfc74…8778` at generations2106..2113.
  Candidate/control C/D/P is
  `32,774/47,963/3,417,505,255` versus
  `32,771/58,825/3,400,084,400`, exact
  `+3/-10,862/+17,420,855`
  (`+0.0091544353%/-18.4649383765%/+0.5123653695%`), route
  `NOT_GREEN|NOT_GREEN`. This is the strongest local decision reduction among
  adaptive r200..415 blocks, with explicit conflict/propagation costs; no gate
  changes.
  Across adaptive r200..415, candidate/control C/D/P is
  `884,896/1,234,366/95,142,237,446` versus
  `884,863/1,189,319/97,207,490,120`, exact
  `+33/+45,047/-2,065,252,674`
  (`+0.003729390877%/+3.787629727600%/-2.124581831555%`).
  Pair13 is incomplete after its negative first half: minus score
  `3610095713863275/48711134008`, plus score and contrast null. Its carriers
  are exactly the r407 field, canonical SHA `09ec4c13…8663`; no redundant
  snapshot. The retained hierarchy is r383 maximum cumulative propagation
  advantage, r391 strongest positive complete pair, r407 strongest
  bounded-state differentiation and r415 strongest single-block decision
  reduction.
  The immutable 193,491-byte mode0444 analysis has SHA
  `8d7281a24a1843486272baac6f2404992bfd628dfdf72cd195e776fb49486970`.
  ACK r415 publishes generation2114 and pending r416 full/query SHA
  `ff31ccea…ff61` / `b7389c8d…d128`. Outside the fixed artifact, ordinary
  r416 status0 confirms that exact selector order in native `solver.assume()`;
  ACK r416 republishes it at generation2115 for r417. This is continuity only,
  not a new capsule or boundary.
  There is no key/entropy/recovery, terminal, speedup or cross-identity
  generalization claim. The complete r423 boundary below supersedes this
  resume point without weakening r415's single-block distinction.
- **Current r423 complete-pair boundary (cumulative/state/complete-pair-D
  record):** Exact non-retrospective r0..423 ends 424×status0 with zero
  Core/model/terminal and 232 complete durable ACK→native links. Native
  r416..423 proves full/query SHA `ff31ccea…ff61` /
  `b7389c8d…d128` at generations2114..2121. Complement candidate/control
  C/D/P is `32,772/54,306/3,251,829,561` versus
  `32,774/57,591/3,411,245,392`, exact
  `-2/-3,285/-159,415,831`
  (`-0.0061023982%/-5.7040162525%/-4.6732443047%`), route
  `NOT_GREEN|NOT_GREEN`.
  Complete Pair13 r408..423 candidate/control is
  `65,546/102,269/6,669,334,816` versus
  `65,545/116,416/6,811,329,792`, exact
  `+1/-14,147/-141,994,976`
  (`+0.001525669387%/-12.152109675646%/-2.084688017409%`). This is the
  strongest completed-pair decision reduction and strongest simultaneous
  D/P reduction among fourteen pairs, with one explicit extra conflict.
  Exact minus/plus scores
  `3610095713863275/48711134008` / `3375592803987/60668872` yield contrast
  `-1137322527930592141373/7988528920907726878452`
  (`-14.236945740460%`, `-142,369 ppm`).
  Across adaptive r200..423, candidate/control C/D/P is
  `917,668/1,288,672/98,394,067,007` versus
  `917,637/1,246,910/100,618,735,512`, exact
  `+31/+41,762/-2,224,668,505`
  (`+0.003378242159%/+3.349239319598%/-2.210988335005%`), a new cumulative
  propagation maximum `41,647,263` beyond r383.
  The byte-identical checkpoint state keeps all 238 carriers nonzero in 237
  signed levels / 234 magnitudes; positive/negative `124/114`, range
  `-875,013..+778,755`, minimum magnitude `913`, L1 `61,419,400`, signed sum
  `2`, canonical carrier SHA `343d428f…c915`. All 238 coordinates changed
  from r407 and 38 flipped sign. Classification is
  `PROVEN_FOURTEEN_PAIR_237_SIGNED_LEVEL_BOUNDED_COMPOUNDING_AND_COMPLETE_PAIR13_DECISION_PROPAGATION_REDUCTION_ONE_CONFLICT_TRADEOFF`.
  r415 retains the strongest single-block decision reduction, r391 the
  positive-contrast complete-pair designation, and r423 the cumulative,
  complete-pair-decision and state records.
  Analysis/state artifacts are 199,994/7,460 B, mode0444, SHA
  `bbf04032a98dd120da7c1967081d2027e12e5481052f1aeae0f3716fbe73bcfb` /
  `d2af1d8dc8f0b79a05fa784267d81ab7fc27e9bdb8bf844c26b24277222caa2b`.
  ACK r423 publishes generation2122 and pending r424 full/query SHA
  `c17a92bf…e74a` / `1b7c1e68…e521`. Outside the fixed artifact, ordinary
  r424 status0 confirms exact native selector actuation and ACK republishes
  generation2123; continuity only. There is no key/entropy/recovery, terminal,
  speedup or cross-identity generalization claim. Observe read-only through
  fixed r431, then r439 to complete Pair14; never signal, restart or mutate
  the live process.
- **Current O1C-0213 terminal state (supersedes every later `LIVE/OPEN`
  sentence below):** O1C-0213 completed naturally at r511 with exact
  512-query/receipt/ACK/checkpoint/result parity and terminal classification
  `ASSUMPTION_CROSSOVER_512_ATTEMPTS_STATUS0`. Native PID16108 and controller
  PID15998 exited naturally with code zero; neither process may restart.
  r0..191 remains the exact matched natural prefix, and all r192..511 receipts
  used the frozen selector SHA `878a978f…` in `solver.assume()` with zero
  selector-contract violations. The completed matched 40-block horizon is
  treatment 31 GREEN / 9 NOT_GREEN versus natural control 21 GREEN /
  2 `STRUCTURAL_GREEN_COST_CONTENDED` / 17 NOT_GREEN. Cumulative r192..511
  treatment/control conflicts are `1,310,926/1,310,947`; decisions
  `1,760,609/1,721,605` (`+2.26556%`); propagations
  `144,943,225,629/138,061,978,442` (`+4.98417%`); wall is `-4.76502%` but
  remains descriptive/load-sensitive. Thus the predeclared r192 first-block
  causal improvement remains `PROVEN`, the within-run structural regime
  difference persists to terminal, and the early decision advantage does not
  persist over the full horizon. No core, model, key bit or recovery occurred.
  O1C-0233/O1C-0234/O1C-0235 seal r255, r319 and terminal at commits
  `03af3e1`/`ab978d2`/`2269bd1`; terminal capsule SHA is `7e3f0719…`.
  Highest-ROI resume is an isolated adaptive-order successor that changes only
  the arm-private selector policy between ACK and next command; the native
  per-query reload, variable set, polarities, query, seed and budget semantics
  remain fixed. No static `878a…` replay is authorized as new science.
- **Invariant interpretation ledger:** O1C-0155's resident O1 Living Exact
  Search closed-loop mechanism is `PROVEN`; cold O1C-0157 `{9,10}` is only
  `UNKNOWN-AT-BUDGET`. O1C-0158 proves same-query resident proof-state
  compounding and the exact M242 core. O1C-0161 proves the next exact M240 rung;
  O1C-0162 is locally `UNKNOWN-AT-BUDGET`. O1C-0166 has now completed its
  natural 512-window budget as 512×status0 and is
  `UNKNOWN-AT-NATURAL-BUDGET`; O1C-0167 has also naturally completed its
  512-window budget and is locally `UNKNOWN-AT-NATURAL-BUDGET`. O1C-0166 and
  O1C-0167 must never restart. O1C-0170/O1C-0171 prove the current 85,504-key exact attic from
  already-paid status-20 clauses, and O1C-0178 proves that the paid exact-core
  inventory is complete at its frozen repository snapshot. Committed O1C-0188
  seals r247's sole new-K event at K `2.376537093971352`, all guards GREEN and
  `+24.8625%` K-squared versus r199. O1C-0191/O1C-0192/O1C-0193 consume the
  sole r319/r351/r383 fixed fallbacks at commits
  `837026a03b6f3935829e8a7c02dc19d8d23c2ce0`,
  `f1b1d847fad129a6404d6c0b86a978afd4bab124` and
  `3d71c6de67e302aebab725d0b042003cf1cff83a`.
  O1C-0196 seals r447's fixed-fallback/new-K co-event at K
  `2.463399808900144`; O1C-0198 seals r463's sole new maximum
  `2.5278320875425995`; O1C-0199 seals r479 below that retained maximum.
  O1C-0200 freezes the natural r511 terminal with 512 status0 receipts and zero
  status10/status20/core/model/recovery. O1C-0197 is therefore
  endpoint-consistent only, not endpoint-predictive or routing-valid.
  O1C-0201 freezes O1C-0167 r15 as a strict-filter FAIL (`L15>1`, `U15>1`)
  without changing its independent ladder authorization. O1C-0202 seals r63;
  O1C-0203 now seals r95 at 96×status0 with no SAT/core/model/GREEN. Blocks
  r80..87 and r88..95 set successive strict K maxima
  `1.4976020508`/`1.5495842937`; RD/RW pass while RP/K fail. O1C-0204 seals
  r111 at 112×status0: the tail cools to K `1.5189337314`/`1.4797582787`,
  both NOT_GREEN. O1C-0205 seals r127 at 128×status0; r120..127 rebounds to a
  strict new overall maximum K `1.5634132857`, still NOT_GREEN because RP/K
  fail while RD/RW pass. O1C-0206 seals r143 at 144×status0: K rises through
  three consecutive strict maxima to `1.7183272425`, just `0.0316727575` below
  the 1.75 guard, but RP/K still fail. O1C-0207 seals r159 at 160×status0:
  r144..151 first passes K≥1.75 and reaches the first 3/4-guard block; RP alone
  fails. O1C-0208 seals r175 at 176×status0: r160..167/r168..175 are two
  adjacent K-gate/3-of-4 blocks, both RP-only fail; the latter sets new overall
  K maximum `1.7810370431`. O1C-0209 seals r191 at 192×status0 with no
  core/model/GREEN; r176..183/r184..191 cool to K
  `1.6908679698`/`1.5602880545`, both K/RP fail and RD/RW pass. O1C-0211
  then seals r199 at 200×status0: r192..199 is O1C-0167's first GREEN at
  K/RP/RD/RW `1.7622834317`/`1.5371040247`/`2.4305994138`/`1.0968129414`.
  Receipt199 remains status0 with no core/model, so this is descriptive only;
  O1C-0212 seals r207 at 208×status0. r200..207 is NOT_GREEN at
  `1.6978845547`/`1.4375931502`/`2.3546443682`/`1.0836087451`; K/RP fail
  and RD/RW pass. The first GREEN is preserved but not immediately repeated,
  and receipt207 still has no core/model. O1C-0214 seals r223 at 224×status0:
  r208..215 is NOT_GREEN at K `1.4793032144`, while r216..223 is the second
  GREEN at K/RP/RD/RW
  `1.8452405296`/`1.6012867594`/`2.7814241901`/`1.1437080685` and a
  `+3.6048372343%` new overall K maximum. The two GREEN regimes are separated
  by two NOT_GREEN blocks; receipt223 still has no core/model and the same PID
  continues unchanged. O1C-0215 seals r239 at 240×status0:
  r224..231 is NOT_GREEN at K/RP/RD/RW
  `1.7901377054`/`1.4642063595`/`2.7173055425`/`1.1142533323`, with only
  RP failing by `2.4445762218%`; r232..239 is NOT_GREEN at
  `1.5704154128`/`1.1517249049`/`2.5243508662`/`1.0857621284`, with K/RP
  failing and RD/RW passing. O1C-0216 seals r255 at 256×status0 after
  r240..247/r248..255 remain NOT_GREEN. O1C-0217 records consecutive RP-only
  new K maxima through r271, and O1C-0218 seals the third GREEN/new maximum at
  r287. O1C-0219 seals the fourth GREEN/new maximum at r303. O1C-0220 seals
  the fifth GREEN and retained overall K maximum `2.1309093524` at r319.
  O1C-0221 retains the strongest unique pattern milestone: r320..327 is the sixth
  GREEN and joins r312..319 as O1C-0167's first adjacent disjoint all-guard
  Double-GREEN pair—the first realized O1C-0169 double-block motif for this
  identity. r328..335 is `STRUCTURAL_GREEN_COST_CONTENDED`, with only K
  failing, and is the third consecutive structurally strong tail block. The
  earlier perfect alternation ends positively through consecutive GREEN.
  O1C-0225 extends r344..391 to the first six consecutive all-guard GREEN
  blocks, then fixes r392..399 as an RP-only NOT_GREEN edge. O1C-0226 records
  a renewed Double-GREEN at r400..415, whose second block reaches K
  `2.099106355224986`, then rank #2. O1C-0227 grows that return to four
  consecutive GREEN blocks through r431. O1C-0228 fixes another RP-only edge
  at r432..439 and its immediate GREEN successor r440..447 at strict new
  overall K maximum `2.135275792738182`, `+0.204909715805801%` over the prior
  `2.1309093524400176`. O1C-0229 then seals r448..455 as
  `STRUCTURAL_GREEN_COST_CONTENDED` and r456..463 GREEN at the retained final
  K maximum `2.1388214351741381`; O1C-0230 seals r464..471 RP-only NOT_GREEN
  and r472..479 GREEN. The terminal suffix is r480..487 RP-only NOT_GREEN,
  r488..495 GREEN, r496..503 GREEN and r504..511 RP-only NOT_GREEN. O1C-0231
  freezes the final canonical 21 GREEN / 2 structural / 41 NOT_GREEN history
  and exact 512×status0 terminal parity with no core/model/key/bit/recovery.
  Final width is 240/generation0 with graceful `attempt_limit_512_status0`;
  controller49928/native50123 are reaped, lock absent and stderr empty.
  O1C-0167 is naturally completed, locally `UNKNOWN-AT-NATURAL-BUDGET`, and
  must never restart.
  O1C-0168
  proves the matched
  memory-on/off difference for the exact
  frozen M240 identity: a fresh process reproduces archived r0/status0 exactly,
  while the resident one-PID trajectory reaches status20 at r106. This narrow
  causal result does not generalize to other queries or recovery; equal-budget
  memory-off remains `OPEN` for the distinct M242 identity.
  These entries are independent and may change only through a concrete artifact.
  [Ledger](research/INVARIANT_SCIENCE_LEDGER.md)
- **Assumption-feed architecture boundary:** inspection of the actual O1C-0167
  native path found that `selector.variables` is loaded, authenticated and
  receipted, while the `solver.assume()` loop still iterates static
  `feed_order_.variables`. O1C-0210 closes this gap only in a new isolated
  native: natural order remains default, crossover is frozen exactly at
  sequence192, r192+ uses loaded selector order, and variable set/query
  mask/candidate literals remain identical. Malformed order/cutoff/count inputs
  fail closed; `make test`, `make isolation-test` and `make capsule` pass.
  Capsule SHA `686f3f98…`, commit `51c04b2`. This is a proven implementation
  mechanism, not cryptanalytic efficacy or launch authority. It could not
  retrofit now-reaped PID50123, and
  O1C-0211/O1C-0212/O1C-0214/O1C-0215/O1C-0216/O1C-0217/O1C-0218/O1C-0219/O1C-0220/O1C-0221/O1C-0222/O1C-0223/O1C-0224/O1C-0225/O1C-0226/O1C-0227/O1C-0228/O1C-0229/O1C-0230/O1C-0231
  explicitly preserve the completed static-natural feed. O1C-0213 v1's footer defect
  was caught before any science call/PID/runtime/query. Minimal v2 adds a real
  zero-query footer test, nice10/one-thread CPU isolation, no GPU/MPS and a 20%
  memory floor checked every eight queries; 14/14 pass. Capsule/payload/commit
  are `8d2fa689…`/`74980069…`/`eb67423`; launch gate is
  `04f873f0…`/`924a4f9`. Exactly one isolated controller/native pair
  PID15998/16108 is `LIVE/OPEN`. r0 natural `f6953e92…` uses 238 assumptions,
  returns status0/no core/model and begins the exact matched control.
  O1C-0232 now seals the prospective causal milestone: r0..191 passes the
  natural-control gate on 3,840/3,840 fields with 192/192/192 parity, and r192
  passes all 12 actuator checks with selector SHA `878a978f…` actually reaching
  `solver.assume()` while variable set, polarities, query and budgets remain
  fixed. In the predeclared r192..199 primary block, conflicts are exactly
  `32,774` in both arms; selector treatment changes decisions
  `50,632→33,719` (`-33.4038%`), propagations
  `3,581,933,282→3,665,605,496` (`+2.3360%`) and K
  `1.762283→2.483203` (`+40.9083%`). Treatment and natural control are both
  GREEN. Wall time changes `-10.5136%` but remains descriptive/load-sensitive.
  The exact-block classification is
  `PROSPECTIVE_FIRST_BLOCK_CAUSAL_ASSUMPTION_ORDER_IMPROVEMENT`.
  The separately prospective persistence evaluation through r223 preserves
  four consecutive treatment GREEN blocks versus control
  GREEN/NOT_GREEN/NOT_GREEN/GREEN.
  Cumulative r192..223 C/D/P is treatment
  `131,090/146,900/15,039,188,881` versus control
  `131,098/202,797/13,560,411,293`: decisions `-27.5630%`, propagations
  `+10.9051%`; wall `-3.6987%` is descriptive. O1C-0232 classifies this only
  as `PROSPECTIVE_R223_CAUSAL_ASSUMPTION_ORDER_PERSISTENCE`, not a second
  primary endpoint or generalization.
  The 62,123-byte capsule `5ea56ddf…`, generator `5e89c763…`, 27 tests and 26
  frozen evidence files all mode `0444` are committed at `a61a1f6`.
  No core/model/key/bit/recovery or broader assumption-order claim follows.
  Post-seal only, r224..231 and r232..239 are also treatment GREEN while both
  matched control blocks are NOT_GREEN; the six-block treatment run and
  cumulative r192..239 decision/propagation/wall changes
  `-23.1581%`/`+13.3049%`/`-0.2083%` are current unsealed observations, not
  O1C-0232 content. O1C-0213 remains the sole live science arm: do not restart,
  signal or alter it; continue the identical 512-window budget and observe
  next only at fixed r255/terminal. Launch no new arm.
- **Latest exact-domain union:** a complete inventory of previously paid,
  same-formula status-20 M244 clauses found eight exact clauses that had never
  entered the 68,096-key attic. O1C-0170 promotes the natural O1C-0126
  BYTE_FORWARD and O1C-0131 P159 terminals for **68,096 → 71,680**
  (`+3,584`). O1C-0171 then promotes six further live receipts for
  **71,680 → 85,504** (`+13,824`). Thus already-paid evidence adds
  **17,408 exact complete-key exclusions** this cycle with zero new solver or
  Full-Round calls. The final full-key fingerprint is
  `b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b`.
  The exact O1C-0136 adaptive M244 control is fully subsumed (`4,096/4,096/0`)
  and is not double-counted. [O1C-0170 capsule](scratch/o1c0170_natural_m244_union_promotion/O1C0170_NATURAL_M244_UNION_PROMOTION_20260723.json)
  SHA `71bd4fa1e5110e684edde26945abf8c6aef34b21c6d48a90d4f474a42e58a211`,
  commit `1c7281b`; [O1C-0171 capsule](scratch/o1c0171_live_m244_union_promotion/O1C0171_LIVE_M244_UNION_PROMOTION_20260723.json)
  SHA `60baa5ef6769ba6e6ac07da0dca191cb5a677d6b68e7e34c0135807769cc078f`,
  commit `2628e53`.
- **Paid exact-core inventory closure:** O1C-0178 exhaustively closes the
  project-only paid exact-core inventory at its frozen 2,299-path snapshot:
  **21 unique qualifying clauses** split as M245=`9`, M244=`10`, M242=`1`,
  M240=`1`, reconstructed from `41` authoritative, `3` byte-copy and `8` toy
  occurrences (`52` total). The scan/current-chain difference is empty and the
  exact attic independently remains **85,504** keys with fingerprint
  `b806410c…`. This is `PROVEN` snapshot completeness with **zero new exact
  keys**, not a claim about future artifacts. [O1C-0178 capsule](scratch/o1c0178_paid_exact_core_inventory_closure/O1C0178_PAID_EXACT_CORE_INVENTORY_CLOSURE_20260723.json)
  SHA `3086503f18b438cb05a4628f76a350937d851d2107f5d1b62377b87afbdc2dad`,
  repair commit `594a1da`.
- **Latest live M238 trajectory:** O1C-0177 seals the r95 fallback after three
  cooling NOT_GREEN blocks. O1C-0179 then records a prospective new K maximum
  `1.771296901397` at r111 while RP alone still fails. O1C-0180 seals 128
  contiguous status0 receipts: block `112..119` raises exact K again to
  **`1.801030703063`** but remains NOT_GREEN solely on RP, then block
  `120..127` passes RP/RD/RW/K at
  `1.517800/2.038073/0.400184/1.758803`, O1C-0166's **first GREEN** block.
  Same-horizon O1C-0162 remains NOT_GREEN (`K=1.258328/1.462921`). These are
  prospective descriptive events, not an endpoint forecast, causal claim or
  routing action: native PID `42472` continues unchanged. First-GREEN is now
  consumed. O1C-0181 then seals 144 contiguous status0 receipts: block
  `128..135` raises K to `1.884427727687` while failing only RP; block
  `136..143` passes all guards at
  RP/RD/RW/K `1.510174/2.353585/0.387287/1.885291`, a repeat GREEN and second
  new maximum. O1C-0182 seals 160 contiguous status0 receipts: block `144..151`
  raises K above two to **`2.008140884458`** but is NOT_GREEN solely on RP;
  block `152..159` remains NOT_GREEN solely on RP at K `1.914857534764`, below
  the r151 maximum, while r159 independently fires the fixed fallback. O1C-0183
  then seals 176 contiguous status0 receipts: block `160..167` is NOT_GREEN
  solely on RP at K `1.896215074887`, while block `168..175` is repeat GREEN
  and raises the live maximum to **`2.018409419024`**. The sealed O1C-0185
  r191 fallback records block `184..191` at K `1.951505769979`
  (K-squared `29951979169012565346304/7864766724874327092171`), with guards
  K/RP/RD/RW `T/F/T/T`: NOT_GREEN solely on RP, below the maximum, and no
  terminal/SAT. All 192 receipts through r191 are status0. No same-horizon
  comparator exists beyond r127. O1C-0186 block `192..199` raises
  K to **`2.126809550830`**, exact K-squared
  `919786329448894273372160/203343243489689663062467`, with positive delta
  `670107540447172511011707620105/1491307553845261586899675354914`
  over r175. Guards K/RP/RD/RW are `T/F/T/T`, so it is NOT_GREEN solely on RP;
  all 200 sealed receipts are status0. O1C-0187 seals block `216..223`, which
  passes every guard (`T/T/T/T`) and repeats GREEN at K `2.097090103983019`,
  exact K-squared `472417785879752981905/107421709184239073592`. It remains
  below the r199 maximum by exact K-squared delta
  `-561369467077958168687462335/4471924610825255070069774264`, so the
  absolute r223 fixed fallback is the sole event; all 224 receipts are status0.
  O1C-0188 then seals r247's sole new-K event. Block `240..247` is all-GREEN
  at K **`2.376537093971352`**, exact K-squared
  `343568826580407482880000/60830944122266382384983`, `+24.8625%` versus
  r199. O1C-0189 consumes the sole r255 fixed fallback; all-GREEN blocks
  `240..247`/`248..255`, K `2.376537093971352`/`2.2368804157599635`, form
  `POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY`. Post-r255 blocks
  `256..263`/`264..271`/`272..279` have K `2.1812898115993753` GREEN,
  `2.1400058714177885` with guards `T/F/T/T`, and `2.155986354961338` GREEN.
  O1C-0190 consumes the sole r287 fixed fallback; block `280..287` is GREEN at
  K `2.2376865449562344`, below r247, and forms another descriptive positive
  double-GREEN breadcrumb with block `272..279`. O1C-0191 consumes r319 as
  the sole fixed-fallback trigger; block `312..319` is GREEN at K
  `2.252948656187314`, below r247, while its preceding block is NOT_GREEN.
  O1C-0192 consumes r351 as the sole trigger; blocks `336..343`/`344..351`
  are GREEN at K `2.167950473686391`/`2.1382424469109433`, an adjacent
  descriptive breadcrumb only. O1C-0193 consumes r383 as the sole trigger;
  blocks `352..359`/`360..367`/`368..375`/`376..383` are GREEN at K
  `2.279219065291073`/`2.1083270002180887`/`2.2787972339597613`/
  `2.2875246023047517`. Blocks `384..391`/`392..399` remain GREEN at K
  `2.3646125710450447`/`2.3356921261642576`, below r247. O1C-0194 seals
  r407's strict new-K event at K `2.3888807614847307`. O1C-0195 seals
  r415's fixed-fallback/new-K co-event at K `2.4132442581270843`; O1C-0196
  seals the analogous r447 co-event at K `2.463399808900144`; O1C-0198 seals
  r463's sole new maximum `2.5278320875425995`; and O1C-0199 consumes r479 as
  the sole fallback trigger with no later maximum. O1C-0200 closes the
  trajectory at natural r511: all 512 receipts are status0, no
  status10/status20/core/model/recovery appears, and the rung is
  `UNKNOWN-AT-NATURAL-BUDGET`. The GREEN history remains descriptive only.
  [O1C-0180 capsule](scratch/o1c0180_o1c0166_seq127_fallback/O1C0180_O1C0166_SEQ127_FALLBACK_20260723.json)
  SHA `db3c40558cda0c2408fc08587de3aa86b96872f86ef083c0bab9bb7a5c64ae36`,
  commit `b4dfcd6`; [O1C-0181 capsule](scratch/o1c0181_o1c0166_seq143_kmax_chain/O1C0181_O1C0166_SEQ143_KMAX_CHAIN_20260723.json)
  SHA `5f2e3f548d68d9fdbeca2f61f21fd8a462801f389a85503d98dc4fe87cc452b8`,
  commit `3912996`; [O1C-0182 capsule](scratch/o1c0182_o1c0166_seq159_kmax_fallback/O1C0182_O1C0166_SEQ159_KMAX_FALLBACK_20260723.json)
  SHA `40dad17da80ef34f4ed4e51b4031cbab979aedb6729a1f0bf2bd2b9c5ba8c5f1`,
  independent audit PASS, commit `59c99c5`; [O1C-0183 capsule](scratch/o1c0183_o1c0166_seq175_kmax_green/O1C0183_O1C0166_SEQ175_KMAX_GREEN_20260723.json)
  SHA `7f871052f953beb071025e48ea8e864744cf89e23047aaea6f618a65f8d1de4e`,
  commit `7fca50f88f43861d4056abb665431d5e96d41a03`. O1C-0185 seals are
  `2956509c97961ce2eca4060bcb3b5e8ffaeb4612a227a9246b0f1000ba4a80a3` /
  `d8163e31c4171a7a9c40a38eb8e9bdcab0da62faa38bf21e9f5b481e882e7dfe` /
  `573ad3f0fe312432368151302fd72b977da6e22e`. O1C-0186 capsule/generator/commit
  are `847904ea5295d8ba5269100d30cf8674bce886272e01b6e5c9b0206cf16b34c8` /
  `e0b6cb83cf20621181ae8f84eded9a4b8adb29d5a503ae386764c4fbdc2e47db` /
  `c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8`. O1C-0187
  capsule/generator/commit are
  `cbae452dc639a5ba40f73430ba47ffbf159ad57e5f9794c815b221297628373c` /
  `5e88a93fba7aefe24bd3e72fd148de319b53b9cb6db94df2f7559ccf22138940` /
  `6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8`. O1C-0188
  capsule/generator/commit are
  `337a5c1e2cff495b37f25206d0a26112c9f350ed4b2cae1e3abe348b3fa2ff7e` /
  `1b66793911e54de7ddddc608e112a11430f440b259fc35d042c1275f8f0e33b1` /
  `f24b89f0355fedf2787dd1af166bed26097fac5d`. O1C-0189 seals are
  `97f6f0f4389798d8fbc65eed708c5647bfb17c36a96581679f626295f92d79c4` /
  `aee22c13392e005ff64823ad505c4f459c794020c791e587c8649bd8b41db449` /
  `d417fee8fcc56a0c9302b7aa38a429cfa155de12`. O1C-0190 seals are
  `a8700eaae06ff4deeca476a1f3b8539ce08eba905a37cbe1d4f1c42794fb58b4` /
  `1ebd7aa7998f49c440a30e24dac38a64a320e7074ec624aedd47e5494ec1c79b` /
  `df3b53b01059a49c1727c21b04010ef9e4f84e6b`. O1C-0191 seals are
  `1b47f8855d1da666f72305dd8cfc30d47af919c26fa2396f309c77f12e08f1c5` /
  `d86a056c5e92326a6d5f4f42baf956802363c42b66257b84d3689d2d88be4381` /
  `837026a03b6f3935829e8a7c02dc19d8d23c2ce0`. O1C-0192 seals are
  `c8b9fa4e5c184b8d25cc784aaab527acb68611b080e5b8b00adfb8515b4840ed` /
  `6827f421c52ece04d6bf4d0d86aafa3130fa50e99a35be2874ca6a22d396a764` /
  `f1b1d847fad129a6404d6c0b86a978afd4bab124`. O1C-0193 seals are
  `4ff7a25215d4eb7db40f632d7c5a183ff5edea93b04fb00184ec9b2a7c8b3ee2` /
  `41f2a7b97a7ed28c4983f556d2addc198e0e234e322d835f3da212305f6c01cf` /
  `3d71c6de67e302aebab725d0b042003cf1cff83a`. O1C-0194 seals are
  `f733263baeec59db5f008ace5aa3c0e7d6268f2f0fdd7b6de44bd26e4df0b43b` /
  `79681399c6c3fc5989ddba23f2e70fdad21ec060aa9e2ec2a87c973e608ffa09` /
  `30ab5de`. O1C-0195 seals are
  `cb9715cec6a362420c0ddabc5e58ee36bf964eee87b683b09d4ac2baf0f0f5ea` /
  `bd4f0b68cd3b38b0cd1417481982e15e2f844ff2978ad984298b264421cf90e7` /
  `cafe25c5dbc57af6b7f7e23ec3f93d019c32cfdb`. O1C-0196/0198/0199/0200
  capsule SHAs are `94f40057…`/`9be5d8c3…`/`be7b04e9…`/`dc52c1d9…`, at
  commits `084281996291b8880edc99ef9d8b0c1c6a28ba3c`,
  `26a51025edf8a3ec5dbcda3b58099d7a530591cd`,
  `f4191f56b7c837bf6b34bae151ccfbbaaaba994f`, and
  `b5bdd3f259e2bee3d36b4ebba3c34eabc361079e`.
- **Latest exact-core rung:** O1C-0161 held one byte-identical M240 query in
  native PID `82070`: attempts 0..105 returned status 0 and attempt 106 returned
  status 20. Total work was 107 attempts, `438,214` conflicts, `791,022`
  decisions, `53,855,841,732` propagations and `20,891.325370 s` native query
  wall at `378,290,176 B` peak. Complete projection proves 65,536 M240 keys,
  16,384 overlap with the prior 18,944-key attic, **+49,152 marginal keys** and
  an exact **68,096-key union**. This is `PROVEN` exact Full-Round domain
  exclusion and same-query resident compounding, not key recovery or an
  equal-total-budget memory-off speed claim. [O1C-0161 result](scratch/o1c0161_resident_m240_compounding/O1C0161_RESIDENT_M240_COMPOUNDING_20260722_RESULT.json)
  SHA `d13bcbfc84f5a896b765910bb33164e80f122c3e09b4609d88d9b21a762c7259`.
- **Prior resident rung:** O1C-0158 changed the byte-identical M242
  query from a cold `status 0` boundary into exact `status 20` after 16
  immediate receipt-linked warm retries in one native PID. The terminal
  attempt needed 1,588 conflicts / 1,877 decisions / 198,223,433 propagations
  and `73.190318 s`; total resident work was 17 attempts, 67,132 conflicts,
  153,747 decisions, 6,971,710,669 propagations and `2,689.590083 s` query
  wall at `279,117,824 B` peak. O1C-0160 exhaustively promotes that M242 cube
  against O1C-0159: **12,800 → 18,944 complete keys**, `+6,144`. Same-query
  resident proof-state compounding, the M242 core and this exact domain gain
  are `PROVEN`; recovered bits/keys remain `0/0`, and equal-budget memory-off
  performance remains open for this M242 identity. O1C-0168 proves the matched
  causal bridge only for its separate frozen M240 identity. [O1C-0158 result](scratch/o1c0158_resident_m242_compounding/O1C0158_RESIDENT_M242_COMPOUNDING_20260722_RESULT.json)
  SHA `611b19f5ecf0f1de09b2adca8016ec062e72eb4209329ebcecb814cf4a1881f5`,
  commit `86fb155`; [O1C-0160 capsule](scratch/o1c0160_m242_union_promotion/O1C0160_M242_UNION_PROMOTION_20260722.json)
  SHA `7cb942c3cb55274294d5098a9db249552dd7cafd05b8e889b67f66473e4ec2bb`,
  commit `a920f5c`.
- **Prior exact-domain promotion:** O1C-0159 promotes five already-paid,
  same-formula M245 clauses from `P034/P110/P159/P244` q126 and
  `P034×P110` q124 into the exact attic. Complete enumeration of all `65,536`
  keys in the 16-coordinate union proves the combined exclusion grows from
  **5,120 to 12,800 complete keys**: `+7,680`, exactly `2.5×`. Each clause
  covers 2,048 keys, overlaps the old attic in 512 and contributes 1,536 new
  keys; the five promoted subcubes are pairwise disjoint. Classification is
  `PROVEN`, with zero new Full-Round/solver calls, pages, target/reveal reads,
  recovered bits or keys. [Exact capsule](scratch/o1c0159_m245_union_promotion/O1C0159_M245_UNION_PROMOTION_20260722.json)
  SHA `f2ebb17b6fe87e87dcc4ec0ae0bba0a73c115dfc8ef0ba06ac0550d4937f9206`,
  combined-key fingerprint `2a726d32f6559f8bb20e566222d5392a48b94929f2367c44fb1f01ddb5579cf3`,
  generator SHA `f49a53b4bf76a09e2522998cbaacf48c86b0807876ccfc622b88807b824b625b`,
  commit `88d6f8b`.
- **Prior exact-domain closure:** O1C-0146 completed the router-selected
  `P034×P110×P244` cube. Its sole full-round q0 returned status 20 / exact
  M247 in `43.961938 s` (`44.547071 s` including load), peak RSS `351,043,584 B`;
  q1 never started. All six resolution orders converge byte-identically on M244
  SHA `e2470369…`, freeing `1..8,34,110,244,256`. Exact enumeration gives prior
  union 4,608, M244 subcube 4,096, overlap 3,584, marginal +512 and union
  **5,120 complete keys** (`d6b4b745…`). Recovered bits/keys remain `0/0`.
  [Result](research/O1C0146_P034_P110_P244_EXACT_GAIN_RESULT_20260722.json) SHA
  `dec706e862f0e79ba09ad3070b708840a01ebf4c6ada5f0af426a80392e58b72`;
  [17/17 capsule](runs/20260722_070347_O1C-0146_exact-p034-p110-p244-m244-cube-gain-v1/RUN.md)
  manifest `72d607901a73a39a6ac59efec281f7beee36eb265d413500a9b3ace92bdd4206`.
- **Latest exact-proof reuse:** O1C-0147's bounded update 9 selected recursive
  M244 distillation. The direct O1C-0148 q0 exhausted its 4,096-conflict boundary
  at status 0 after `115.967392 s` query work (`116.384158 s` including load),
  `4,099` conflicts, `12,470` decisions, `311,137,379` propagations and
  `411,779,072 B` peak: no exact gain. O1C-0149 ingested that UNKNOWN into the
  same fixed `10,296 B` state (`update 10`) and selected injected persistent
  reuse. O1C-0150 then reactivated the same exact M244 at status 20 in
  `14,360 µs`, zero conflicts/decisions and `19,651` propagations, with
  `204,210,176 B` peak and `0.447652 s` including load. This is an exact
  same-core proof-work reduction—about `8,075×` raw query wall, `15,833×`
  propagations and `260×` total wall—not new domain gain or recovery. Its raw
  receipt entered the live selector by generation 874 / status-20 count 24.
  H126 remains `SUPPORTED`; exact persistent receipt reuse is supported at
  same-core reactivation only.
  [Result](research/O1C0150_PERSISTENT_M244_REUSE_Q0_RESULT_20260722.json) SHA
  `73529437…`; [17/17 capsule](runs/20260722_073031_O1C-0150_persistent-m244-reuse-proof-work-v1/RUN.md)
  manifest `4d54acee6693349f3e758145f4fb7d49051dfeee387dd94f46333096e16abb46`.
- **Latest persistent-deletion result:** O1C-0151 consumed the O1C-0150 reward
  as bounded update 11 while state remained exactly `10,296 B`, then selected
  one same-PID 128-variable deletion. O1C-0152 reactivated the injected M244 at
  q0/status 20 in `11,414 µs`, then q1 queried M116 and returned status 0 in
  `4.496016 s` at the 4,096-conflict boundary (`49,560` decisions,
  `12,219,113` propagations); total wall was `5.098147 s`, peak RSS
  `412,729,344 B`. Thus this first 128-drop is too aggressive as an exact-gain
  action at this boundary: union remains 5,120 and recovered gain/bits/keys are
  `0/0/0`. The same-PID proof state and UNKNOWN receipt are retained. Raw
  transcript ingestion was observed at selector generation 990; later live
  generations may advance. [Result](research/O1C0152_PERSISTENT_M244_DELETION_Q1_RESULT_20260722.json)
  SHA `81aa91016de9a4a5a47dee4296853348457d743e50a26f47657a1cff0604cfd7`;
  [17/17 capsule](runs/20260722_075819_O1C-0152_persistent-m244-same-pid-m116-status0-v1/RUN.md)
  manifest `7005bb1875ff8affca5ca1fbc35f1d2e0d32b4d3ed121d4f5c7586d61bc9a291`.
- **Resident proof loop terminal:** O1C-0154 was `GO` after `18/18` tests and
  consumes O1C-0152 once as bounded update 12; selector state remains exactly
  `10,296 B` (SHA `3dd4cd64…`). O1C-0155 proved the living mechanism in native
  PID `74006`; its Q062 milestone recorded 63 boundary commands, scheduler
  generations rising strictly `1132..1479`, selector ACK 1488, and all 62
  deletion masks are unique with zero repeats. Statuses are one status-20 q0
  plus 62 status-0 deletions across `2×128 / 4×64 / 8×32 / 16×16 /
  31×8 / 1×4`. Aggregate work is `253,987` conflicts, `1,448,099` decisions,
  `14,078,476,409` propagations and `4,988.544298 s` query wall; peak RSS is
  `514,572,288 B`. The same-PID and receipt-before-command invariants were
  achieved through Q062. The process then ended naturally at
  `2026-07-23T04:07:11+02:00` with footer `query_count=489`, final width 244,
  SAT/UNSAT/UNKNOWN `0/1/488`, accepted shrinks `0`, terminal
  `hierarchical_deletion_complete`; PID `74006` is gone. Total terminal work is
  `1,999,165` conflicts, `3,994,677` decisions and `191,460,476,799`
  propagations at `816,660,480 B` peak. The mechanism remains `PROVEN`, while
  this branch adds no narrower core, key or recovery. [Preflight](research/O1C0154_RESIDENT_PROOF_LOOP_PREFLIGHT_20260722.json)
  SHA `1ed2cbeb…`; [immutable milestone](research/O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q062_20260722.json)
  SHA `5294d896319560ab5e50cb0e319a453b1a031964b3b6d731434717e3c4935111`,
  commit `a28be4a`; [self-contained terminal capsule](scratch/o1c0184_o1c0155_terminal_capsule/O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json)
  SHA `96bdb94db85de6ce7bfd00f0c38ec91bfc0e0df6eba13766109b83d189ec0408`;
  [frozen transcript](scratch/o1c0184_o1c0155_terminal_capsule/frozen/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl)
  SHA `ac26ec91f9eefc51368ea2d69591186240568345521d3459cd28fc794946df0f`;
  [frozen terminal result](scratch/o1c0184_o1c0155_terminal_capsule/frozen/O1C0155_RESIDENT_PROOF_LOOP_RESULT_20260722.json)
  SHA `adf08537958df0004596d5188a87f95a5c0875e395537c07a1bab7aafcb9a568`,
  14/14 package tests plus a 19/19 fresh-Git-archive audit, initial commit
  `e0422be`, reproducibility repair commit `6bb801b`.
  The
  per-query live scheduler is the O1C-0128 selector; O1C-0154's 10,296-B
  operator state is its preflight/router state, not the driver of every live
  command.
- **Latest targeted transfer test:** four independent mature O1C-0131 streams
  had accepted the `{9,10}` pair drop at q126, but the prospective cold
  O1C-0157 M244-minus-`{9,10}` query returned status 0 at the fixed 4,096-
  conflict boundary after `108.059198 s`, `13,586` decisions and
  `260,149,743` propagations; peak RSS was `305,659,904 B`. Thus no M242 core,
  exact-domain gain, recovered bit or key is claimed and the union remains
  5,120. The exact closure is narrow: replicated late-run coordinate selection
  was not proved in this fresh state at this budget. The next discriminator
  is an intentional same-PID cold/warm revisit under the explicit-mask resident
  protocol, separating accumulated solver state from coordinate identity.
  [Result](scratch/o1c0157_m244_p009_p010/O1C0157_M244_P009_P010_RESULT_20260722.json)
  SHA `c7b463cb21f5012abc9efd61e555e331266abcc0f6dc6341e8042919ecae844b`;
  preflight SHA `354d9377…`; commits `41ba9ba` / `35c3265`.
- **Resident M238 transition:** O1C-0162 ends naturally as
  `RESIDENT_128_ATTEMPTS_STATUS0`. Its identical `{251,252}` query accumulates
  `524,380` conflicts, `1,298,853` decisions and `52,715,006,092` propagations
  in native PID `33637`. All 50 receipts 78..127 remain below 9,100 decisions;
  last-eight versus first-eight means are `7,192.75` vs `16,037.75` decisions
  (`-55.151128%`) and `432,040,693.625` vs `309,502,539.125` propagations
  (`+39.591971%`), with `+211.249679%` propagations per decision. Receipt 98
  sets the `4,382`-decision minimum. This is a strong same-query resident regime
  shift and a local `{251,252}` `UNKNOWN-AT-BUDGET`, with no new exact gain.
  [Terminal summary](research/O1C0162_RESIDENT_M238_COMPOUNDING_TERMINAL_20260722.json)
  seals result SHA `dcf80f18…`; the R095 and R063 prefixes remain immutable.
- **Active resident frontier:** O1C-0166's `{25,235}` rung is terminal.
  O1C-0200 freezes 512 contiguous status0 receipts through r511, final width240,
  zero status10/status20/core/model/recovery and graceful
  `attempt_limit_512_status0`; classify only this identity and natural budget
  as `UNKNOWN-AT-NATURAL-BUDGET`. Its conditional `+196,608` / 282,112 union
  was not realized, so the exact attic stays 85,504. O1C-0167 independently
  revalidated that terminal evidence and launched the third disjoint M238 pair
  `{200,18}` under `GO_THIRD_PAIR_M238_COLD_SUCCESSOR`. O1C-0201 seals r0..15
  as 16×status0 and strict-filter FAIL: `L15>1`, `U15>1`; this does not revoke
  the independent ladder authorization. O1C-0202 now seals r0..63 as 64×status0
  with no SAT/core/model/GREEN. All seven blocks are NOT_GREEN at K
  `1.1447460952`/`1.1805944302`/`1.2653396106`/`1.2571678406`/
  `1.3872393191`/`1.3988696645`/`1.2821928096`. O1C-0203 extends the sealed
  prefix through r95: the four new blocks have K
  `1.3555769494`/`1.3983123240`/`1.4976020508`/`1.5495842937`; the last two
  are successive strict maxima and pass RD/RW while RP/K remain below GREEN.
  O1C-0204 extends the same PID through r111 with K
  `1.5189337314`/`1.4797582787`: both blocks are NOT_GREEN and cool
  `-1.977986119688%`/`-4.506112723359%` from the retained r95 peak, while the
  closing block remains `+5.782426783256%` above O1C-0202's best. Tail
  adjacent flags remain false. O1C-0205 extends through r127: r112..119 is
  NOT_GREEN at K `1.4784954010`; r120..127 rebounds to the strict new overall
  maximum `1.5634132857`, `+0.892432384283%` over the r95 peak and
  `+11.762612728885%` over O1C-0202's best. RD/RW pass while RP/K fail and
  tail adjacent flags remain false. O1C-0206 extends through r143 with three
  consecutive strict maxima
  `1.5634132857→1.5870841602→1.7183272425`. The final block remains NOT_GREEN:
  RD/RW pass, RP `1.200926788692` and K fail; only `+1.843231994452%` relative
  K remains to 1.75. O1C-0207 extends through r159: r144..151 reaches K
  `1.7522379130`, the first
  K≥1.75 and first 3/4-guard block for O1C-0167. K/RD/RW pass; RP
  `1.462802815874` alone fails by `0.037197184126`. r152..159 cools to
  `1.5973679658`, still `+14.189906773175%` over O1C-0202's best. O1C-0208
  extends through r175: r160..167/r168..175 both pass K/RD/RW and fail
  only RP at K `1.7658520961`/`1.7810370431`; the second is a strict new
  overall maximum. They are the first adjacent K-gate/3-of-4 pair, but neither
  is GREEN. O1C-0209 extends through r191 as 192×status0: r176..183/r184..191
  are NOT_GREEN at `1.6908679698`/`1.5602880545`, both K/RP fail and RD/RW
  pass. O1C-0211 then consumes the first GREEN at r192..199 with
  K/RP/RD/RW `1.7622834317`/`1.5371040247`/`2.4305994138`/`1.0968129414`.
  The GREEN comes from RP rebound below the retained r175 K maximum; receipt199
  remains status0 with no core/model. O1C-0212 then seals r207 as 208×status0:
  r200..207 is NOT_GREEN at K/RP/RD/RW
  `1.6978845547`/`1.4375931502`/`2.3546443682`/`1.0836087451`; K/RP fail
  while RD/RW pass. This localizes the first GREEN without erasing it.
  O1C-0214 extends through r223: r208..215 is NOT_GREEN at
  `1.4793032144`/`1.2675862678`/`2.3144045036`/`1.1578470534`, then
  r216..223 is the second GREEN at
  `1.8452405296`/`1.6012867594`/`2.7814241901`/`1.1437080685` and raises
  the overall K maximum `3.6048372343%`. O1C-0215 extends the immutable prefix
  through r239 as 240×status0: r224..231 is NOT_GREEN at
  `1.7901377054`/`1.4642063595`/`2.7173055425`/`1.1142533323`, with only
  RP failing, and r232..239 is NOT_GREEN at
  `1.5704154128`/`1.1517249049`/`2.5243508662`/`1.0857621284`, with K/RP
  failing. O1C-0216 seals r255 at 256×status0 after r240..247/r248..255 remain
  NOT_GREEN. O1C-0217 then seals consecutive strict new overall K maxima
  through r271. O1C-0218 seals the third GREEN/new maximum at r287. O1C-0219
  seals the fourth GREEN/new maximum at r303. O1C-0220 seals r304..311 as
  RP-only NOT_GREEN and r312..319 as the fifth GREEN/new maximum
  `2.1309093524`. O1C-0221 then seals r320..327 as the sixth GREEN and first
  adjacent Double-GREEN with r312..319; r328..335 is
  `STRUCTURAL_GREEN_COST_CONTENDED`, making a third structurally strong tail
  block. O1C-0222 seals r336..343 as canonical NOT_GREEN and r344..351 as the
  seventh GREEN. O1C-0223 seals r352..359/r360..367 as the eighth/ninth GREEN,
  completing the first Triple-GREEN and aligned top-five cluster. O1C-0224
  extends the run to five GREEN blocks through r383; O1C-0225 reaches six
  through r391 and fixes the RP-only r392..399 edge. O1C-0226/O1C-0227 then
  establish a renewed four-GREEN run through r431. O1C-0228 seals the next
  RP-only edge and immediate r440..447 GREEN at strict new overall K maximum
  `2.135275792738182`. O1C-0229 seals r456..463 at the retained final K
  maximum `2.1388214351741381`; O1C-0230 seals the r472..479 GREEN rebound.
  O1C-0231 closes the stream naturally at 512×status0, final width240/
  generation0 and exact parity, with no core/model/key/bit/recovery. The
  canonical terminal history is 21 GREEN / 2 structural / 41 NOT_GREEN.
  O1C-0167 is locally `UNKNOWN-AT-NATURAL-BUDGET` and must never restart.
  O1C-0165
  remains reserved for a positive exact M238 parent and would then target M236.
- **Productive-compounding breadcrumb:** O1C-0169 defines one exact-rational,
  eight-receipt routing score over implication pressure, decision release and
  wall/propagation cost. Retrospectively, successful O1C-0161 first produces two
  disjoint green windows at `40..47` and `48..55`, 51 status-0 receipts before
  its status-20 terminal; O1C-0162 never qualifies and reaches maximum
  `K=1.4767898331877847`. O1C-0166's immutable candidate through sequence 23
  records block `8..15` at `K=0.899034` and block `16..23` at
  `RP=1.419609`, `RD=1.091556`, `RW=0.806380`, `K=1.244822`; decision
  `NOT_GREEN_YET_INCONCLUSIVE` authorizes no stop or switch. A read-only prefix
  evaluation through sequence 31 then rises again to `RP=1.502423`,
  `RD=1.163594`, `RW=0.875136`, `K=1.322199`, with the RP threshold passed for
  the first time. O1C-0173 seals that exact 51,202-byte prefix. O1C-0174 then
  seals r39: block `32..39` reaches `RP=1.522065`, `RD=1.427609`,
  `RW=0.722116`, `K=1.474081`, still non-green but strictly between the
  terminal-negative and successful references on K/RP/RD. O1C-0175 combines
  the next two already-paid blocks in one 88,693-byte prefix checkpoint:
  `40..47` gives `1.466385/1.721578/0.599495/1.588866`, and `48..55`
  gives `1.454550/1.762381/0.483122/1.601084`. Both remain non-green because
  RP/RD/K miss their exact gates, but the six disjoint post-baseline K values
  rise strictly `0.899034→1.244822→1.322199→1.474081→1.588866→1.601084`.
  At both new horizons O1C-0166 remains between O1C-0162 and O1C-0161 on
  K/RP/RD; RW is lower but load-sensitive. O1C-0176 seals the next mechanism
  transition through r71. Block `56..63` reaches `RP=1.430917`, `RD=2.140010`,
  `RW=0.452014`, `K=1.749907`: RD passes for the first time and K misses 1.75
  by only `0.0000925543` (`0.0105774%` in exact K-squared), leaving RP as the
  clear gate failure. Block `64..71` reaches `1.289456/2.303230/0.455076/1.723343`:
  RD strengthens again, but falling RP causes the first K decline and prevents
  a false-positive GREEN. At r71 K/RD remain between both references while RP
  falls below even terminal-negative O1C-0162. O1C-0177's fixed r95 fallback
  then seals three cooling NOT_GREEN blocks at K
  `1.718909/1.706567/1.641923`. Under the unchanged score and PID, O1C-0179
  records a new K maximum `1.771297` at r111 while RP alone fails. O1C-0180
  raises K again to `1.801030703063` at r119, also failing only RP, before
  `120..127` becomes the first GREEN at
  `1.517800/2.038073/0.400184/1.758803`. Same-horizon O1C-0162 remains
  NOT_GREEN. This prospective event path strengthens the descriptive
  discriminator but status remains 0 and supplies no endpoint forecast or
  process action. First-GREEN is consumed. O1C-0181 subsequently raises K to
  `1.884427727687` at r135 while RP alone fails, then to `1.885291336360` at
  r143 in a repeat GREEN. With both reference traces ended, no same-horizon
  comparator is fabricated beyond r127. O1C-0182 raises K again to
  `2.008140884458` at r151 while RP alone fails; r159 is NOT_GREEN at
  `1.914857534764`, below that maximum, but fires the predefined fallback.
  O1C-0183 then records r167 NOT_GREEN solely on RP at K `1.896215074887`
  and r175 repeat GREEN/new maximum K `2.018409419024`; all 176 sealed
  receipts remain status0. The sealed O1C-0185 r191 fallback is also status0:
  block `184..191` is NOT_GREEN solely on RP at K `1.951505769979`, below the
  maximum, with no terminal/SAT. O1C-0186 then raises K to
  `2.126809550830` at r199, a new maximum, while remaining NOT_GREEN solely on
  RP; all 200 sealed receipts remain status0. O1C-0187 records repeat GREEN at
  r223 K `2.097090103983`, below the maximum, and consumes the absolute fixed
  fallback as the sole event; all 224 sealed receipts remain status0. O1C-0188
  raises the maximum to `2.376537093971352` at r247 in an all-GREEN block.
  O1C-0191/O1C-0192/O1C-0193 consume the r319/r351/r383 fixed fallbacks as
  their sole sealing triggers. Blocks336..399 form eight consecutive GREEN
  blocks below r247. O1C-0194 seals r407's strict new-K event at K
  `2.3888807614847307`. O1C-0195 seals the r415 fixed-fallback/new-K co-event
  at K `2.4132442581270843`; O1C-0196 seals the r447 co-event at K
  `2.463399808900144`; O1C-0198 seals r463's sole new maximum at K
  `2.5278320875425995`; and O1C-0199 consumes r479 below that maximum.
  O1C-0200 freezes r511 as the natural 512×status0 endpoint. Thus the GREEN
  streak and maxima remain descriptive, not endpoint-predictive or causal.
  O1C-0197's per-receipt envelope is only endpoint-consistent on this completed
  identity. O1C-0201 freezes the independent O1C-0167 r15 pilot as a strict
  FAIL (`L15>1`, `U15>1`) and first-block NOT_GREEN K `1.1447460951622164`;
  neither filter result authorizes or revokes a ladder route. O1C-0202 seals
  r63; O1C-0203 extends the bounded trajectory to r95 with 96×status0 and no
  GREEN. Its r80..87/r88..95 blocks set successive maxima
  `1.4976020508`/`1.5495842937`, a `+10.774029416992%` gain over the prior
  best; RD/RW pass while RP/K fail, and all adjacent flags remain false.
  O1C-0204 records local cooling at r103/r111 without replacing the r95
  maximum: K `1.5189337314`/`1.4797582787`, both NOT_GREEN; the closing block
  remains `+5.782426783256%` above O1C-0202's best. O1C-0205 then records the
  post-plateau rebound: r120..127 reaches a strict new maximum
  `1.5634132857`, RD/RW pass while RP/K fail, and the block remains NOT_GREEN.
  O1C-0206 adds strict maxima at r135/r143, ending at `1.7183272425`; the last
  is `+8.269446925108%` over r135 and only `0.031672757503093` below K=1.75,
  but RP/K still fail. O1C-0207 then crosses K=1.75 at r151:
  `1.7522379130`, K/RD/RW pass and only RP fails. The closing r159 block cools
  `-8.838408646427%` from that peak. O1C-0208 then gives two adjacent
  K-gate/3-of-4 blocks at r167/r175, with a new overall maximum
  `1.7810370431`; RP alone still fails. O1C-0209 records two post-peak cooling
  blocks through r191 at K `1.6908679698`/`1.5602880545`, both K/RP fail and
  RD/RW pass. O1C-0211 then records the first all-guard GREEN at r199:
  K/RP/RD/RW `1.7622834317`/`1.5371040247`/`2.4305994138`/`1.0968129414`.
  It arrives by RP rebound, not a new K maximum, and remains status0 with no
  core/model. O1C-0212 immediately returns to NOT_GREEN at r207:
  K/RP/RD/RW `1.6978845547`/`1.4375931502`/`2.3546443682`/`1.0836087451`.
  K/RP fall `3.6542860203%`/`6.4739193274%` from the first GREEN while RD/RW
  remain passing. O1C-0214 adds r208..215 NOT_GREEN and then r216..223 as the
  second GREEN/new overall K maximum at K `1.8452405296`, `+3.6048372343%`
  over r175. The two GREEN regimes recur after two NOT_GREEN blocks. O1C-0215
  then seals r224..231/r232..239 as two NOT_GREEN blocks: the former is
  RP-only fail at K `1.7901377054`, the latter fails K/RP at K
  `1.5704154128`; O1C-0216 seals two further NOT_GREEN blocks through r255.
  O1C-0217 then produces consecutive strict overall K maxima through r271.
  O1C-0218 seals the third GREEN/new maximum at r287. O1C-0219 produces the
  fourth GREEN/new maximum at r303. O1C-0220 produces the fifth GREEN and
  retained K maximum `2.1309093524` at r319. O1C-0221 then produces the
  strongest pattern milestone: r320..327 completes the first adjacent
  Double-GREEN with r312..319, and r328..335 is a third structurally strong
  tail block with only K failing. The earlier perfect alternation ends
  positively through consecutive GREEN. O1C-0222 returns to the seventh GREEN
  at r344..351; O1C-0223 extends it through r367 into the first Triple-GREEN,
  with aligned ranks #5/#3/#4. O1C-0224/O1C-0225 extend the run to six GREEN
  blocks through r391 before the RP-only r392..399 edge. O1C-0226/O1C-0227
  establish a renewed four-GREEN sequence through r431; O1C-0228 then seals
  another RP-only edge and an immediate GREEN/new overall K maximum
  `2.135275792738182` at r447. O1C-0229 raises the retained maximum to
  `2.1388214351741381` at r463; O1C-0230/O1C-0231 preserve the final rebound
  and 21/2/41 terminal history. The score remains supported and descriptive;
  the exact rung nevertheless ends `UNKNOWN-AT-NATURAL-BUDGET`.
  O1C-0174 capsule SHA is `91465e76…`, commit `4a6093c`; O1C-0175 capsule SHA
  is `136b118e…`, commit `21069f7`; O1C-0176 capsule SHA is `87e82b7a…`,
  committed as `bc9dd2d`; O1C-0177/O1C-0179/O1C-0180/O1C-0181/O1C-0182/
  O1C-0183 capsules are
  `c41926b2…`/`40ff7025…`/`db3c4055…`/`5f2e3f54…`/`40dad17d…`/`7f871052…`,
  commits `3a2607f`/`2763251`/`b4dfcd6`/`3912996`/`59c99c5`/`7fca50f`.
  O1C-0185 capsule/generator/commit are `2956509c…`/`d8163e31…`/
  `573ad3f0fe312432368151302fd72b977da6e22e`. O1C-0186
  capsule/generator/commit are `847904ea…`/`e0b6cb83…`/
  `c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8`. O1C-0187
  capsule/generator/commit are `cbae452d…`/`5e88a93f…`/
  `6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8`. O1C-0188
  capsule/generator/commit are `337a5c1e…`/`1b667939…`/
  `f24b89f0355fedf2787dd1af166bed26097fac5d`. O1C-0189
  capsule/generator/commit are `97f6f0f4…`/`aee22c13…`/
  `d417fee8fcc56a0c9302b7aa38a429cfa155de12`. O1C-0190
  capsule/generator/commit are `a8700eaa…`/`1ebd7aa7…`/
  `df3b53b01059a49c1727c21b04010ef9e4f84e6b`. O1C-0191
  capsule/generator/commit are `1b47f885…`/`d86a056c…`/
  `837026a03b6f3935829e8a7c02dc19d8d23c2ce0`. O1C-0192
  capsule/generator/commit are `c8b9fa4e…`/`6827f421…`/
  `f1b1d847fad129a6404d6c0b86a978afd4bab124`. O1C-0193
  capsule/generator/commit are `4ff7a252…`/`41f2a7b9…`/
  `3d71c6de67e302aebab725d0b042003cf1cff83a`. O1C-0194
  capsule/generator/commit are `f733263b…`/`79681399…`/`30ab5de`. O1C-0195
  capsule/generator/commit are `cb9715ce…`/`bd4f0b68…`/
  `cafe25c5dbc57af6b7f7e23ec3f93d019c32cfdb`. O1C-0196/0197/0198/0199/
  O1C-0200/O1C-0201/O1C-0202/O1C-0203/O1C-0204/O1C-0205/O1C-0206/O1C-0207/
  O1C-0208/O1C-0209/O1C-0211/O1C-0212/O1C-0214/O1C-0215/O1C-0216/O1C-0217/
  O1C-0218/O1C-0219/O1C-0220/O1C-0221/O1C-0222/O1C-0223/O1C-0224/O1C-0225/
  O1C-0226/O1C-0227/O1C-0228/O1C-0229/O1C-0230/O1C-0231 capsule SHAs are
  `94f40057…`/`65d13697…`/`9be5d8c3…`/`be7b04e9…`/`dc52c1d9…`/
  `75722db4…`/`86ec8166…`/`503d3322…`/`1c85b6a7…`/`084f9705…`/
  `6901c7cd…`/`4d5b7d16…`/`902718bb…`/`9c727e38…`/`1c3f47ba…`/
  `c147bfd7…`/`34a6d2b0…`/`facf3924…`/`99f2d3f5…`/`0c0e22f5…`/
  `8892d3ea…`/`bd569513…`/`40a69535…`/`7f28e6c0…`/`5d2f38f9…`/`b242bc1f…`/
  `91ee2d81…`/`d6ebebfe…`/`de1e70be…`/`7d2f336c…`/`11e50363…`/`aeefca37…`/
  `350a4b95…`/`2b7b6e0f…`; their
  commits are `0842819962`,
  `87eba005e8`, `26a51025ed`, `f4191f56b7`, `b5bdd3f259`, `41e224caac`,
  `7f5d86b12f`, `f2d3606`, `42318fc`, `082be9c`, `5dbd623`, `f4b2661`,
  `e2d6350`, `671f408`, `9f3175a`, `006c639`, `7ea440b`, `ca15a49`,
  `882b104fd18eaa1f4282f5cf0a532c6a99b8d4ac`, `960e4bd` and
  `6c1b77750537c28566b236591ef4bfe7321cd64a` and
  `f14e768a422840528bdd1b68347b51de5aa2fbce` and
  `7fccc89806d341ac4321e02a48c15ca96aa0014e` and
  `280d3c571fe0d0dbb5b100042cc2a70599ed57d6` and
  `6f236e13de08d1f0def0061e4c8c41b451070980` and
  `0847a67f006f35f3ef2d54ca7ca00c46a3e20b11` and `65124dc` and
  `6a412a9` and `add5fb9` and `0603718` and `c19b390` and `02f940a` and
  `02b92df` and `6f72ba9`.
  O1C-0210's separate actuator capsule/
  commit are `686f3f98…`/`51c04b2`; it is not part of the completed
  O1C-0167 score path.
  O1C-0213 v1's historical arm-private package capsule/payload/commit are
  `942a0988…`/`5178be77…`/`dc1485b`. Its corrected parallel-v2
  capsule/payload/commit are `8d2fa689…`/`74980069…`/`eb67423`; the separate
  PID15998/16108 arm is now `LIVE/OPEN` and remains outside O1C-0167's static
  natural score path. O1C-0232 capsule/generator/commit are
  `5ea56ddf…`/`5e89c763…`/`a61a1f6`; they seal the exact r192..199 primary
  causal block and prospective persistence through r223 without stopping or
  modifying the live arm.
  The sealed r23 candidate SHA is `6570c0ec…`; the immutable
  [reference capsule](scratch/o1c0169_productive_compounding_score/O1C0169_PRODUCTIVE_COMPOUNDING_REFERENCE_20260723.json)
  has SHA `0f4a2822…`, payload SHA `ec96bd58…`, commit `006d6af`.
- **Exact successor and completed matched control:** O1C-0166's natural
  512-status0 terminal satisfies only the predecessor gate. O1C-0167 at commit
  `995e354` separately revalidates terminal evidence and launches the third
  disjoint M238 pair `{200,18}` under an independent GO preflight. O1C-0201's
  r15 strict-filter FAIL is local to that pilot and does not stop the live
  ladder. O1C-0202 seals r63; O1C-0203 seals r95 at 96×status0 with no GREEN
  or terminal event, but successive strict K maxima and RD/RW guard passes in
  the final two blocks. O1C-0204 seals r111 at 112×status0 with two cooling
  NOT_GREEN blocks. O1C-0205 seals r127 at 128×status0 and replaces r95 with
  the strict new maximum `1.5634132857`; it is still NOT_GREEN. O1C-0206 seals
  r143 at 144×status0 with three consecutive strict K maxima ending at
  `1.7183272425`, still NOT_GREEN. O1C-0207 seals r159 at 160×status0; r151 is
  the first K-gate/3-of-4 guard pass, with RP alone failing. O1C-0208 seals
  r175 at 176×status0 with two adjacent K-gate/3-of-4 blocks and new maximum
  `1.7810370431`, still RP-only fail. O1C-0209 seals r191 at 192×status0 with
  two post-peak cooling blocks, both K/RP fail and RD/RW pass. O1C-0211 seals
  r199 at 200×status0 and the first GREEN: K/RP/RD/RW
  `1.7622834317`/`1.5371040247`/`2.4305994138`/`1.0968129414`. It remains
  status0 with no core/model and is descriptive only. O1C-0212 seals r207 at
  208×status0; r200..207 is NOT_GREEN with K/RP falling while RD/RW pass, so
  the first GREEN is preserved but not immediately repeated. O1C-0214 seals
  r223 at 224×status0: r208..215 is NOT_GREEN and r216..223 is the second
  GREEN/new overall K maximum. O1C-0215 seals r239 at 240×status0:
  r224..231 is RP-only NOT_GREEN, r232..239 is K/RP NOT_GREEN, and the
  retained maximum/GREEN set do not change. The immutable classification is
  `IMMUTABLE_O1C0167_R239_FIXED_BOUNDARY_NO_NEW_GREEN_OR_K_MAX_STATUS0`.
  O1C-0216 seals r255, and O1C-0217 seals consecutive new K maxima through
  r271. O1C-0218 seals the third GREEN/new maximum at r287. O1C-0219 seals
  the fourth GREEN/new maximum at r303. O1C-0220 seals r319 at 320×status0:
  r312..319 is the fifth GREEN/new maximum `2.1309093524`. O1C-0221 seals
  r335 at 336×status0: r320..327 completes the first adjacent Double-GREEN,
  while r328..335 is `STRUCTURAL_GREEN_COST_CONTENDED`; full parity passes.
  O1C-0222 seals r351 at 352×status0: r344..351 is the seventh GREEN and
  aligned third-highest K. O1C-0223 seals r367 at 368×status0 and the first
  Triple-GREEN/top-five cluster; O1C-0224 extends it through r383 into the
  first five consecutive GREEN blocks. O1C-0225 seals the six-GREEN edge
  through r399. O1C-0226/O1C-0227 extend a renewed GREEN run through r431,
  and O1C-0228 seals r447 at 448×status0 with strict new overall K maximum
  `2.135275792738182`. O1C-0229 seals the final maximum
  `2.1388214351741381` at r463; O1C-0230 seals the r479 rebound; O1C-0231
  freezes the natural 512×status0 terminal. O1C-0167 is complete and must
  never restart.
  O1C-0210's selector-assumption actuator is isolated. O1C-0213 v2 now runs
  separately in PID15998/16108. O1C-0232 seals the exact r0..191 natural
  control, actual r192 selector actuation and predeclared r192..199 causal
  improvement, plus prospective persistence through r223. The arm remains
  live under its unchanged 512-window budget; the next fixed observation is
  r255/terminal.
  O1C-0167 and all O1C-0215..0231 boundaries remain frozen static-natural
  evidence.
  O1C-0168's preflight at commit `7ddd623` prepared the matched
  one-call M240 memory-off control: native capacity remains 512, the executor is
  hard-capped at one query, the full archived 107-receipt resident trajectory is
  audited, and a fresh receipt must canonically reproduce O1C-0161 r0 except PID
  and wall time before any causal bridge is allowed. Its validate-only payload
  SHA is `3af4f49d…`; 16/16 tests plus the real zero-query native-header smoke
  pass. After O1C-0155 naturally freed its exact-search core, O1C-0168 ran once.
  Fresh PID `94781` returned status0 with `4,097` conflicts, `16,104` decisions,
  `230,175,886` propagations and `43.712642 s` native receipt wall
  (`44.063026 s` total), then completed exact ACK/STOP/footer and was reaped.
  Its scientific receipt SHA `8fe82d22965883b58920a5168807b603065f18816fbea6d5e1bd091b95d1b59c`
  exactly equals archived O1C-0161 r0 with `mismatch_fields=[]`; only PID/wall
  are excluded. Together with archived `106×status0 → r106 status20`, this is
  `DETERMINISTIC_MATCHED_COLD_R0_CONTROL` and proves causal resident benefit for
  this exact frozen M240 identity/equal-total-budget geometry only. No broader
  query, key or recovery claim follows, and the equal-budget memory-off question
  remains open for the distinct O1C-0158 M242 identity. [Result](scratch/o1c0168_m240_memory_off_control/O1C0168_M240_MEMORY_OFF_CONTROL_20260722_RESULT.json)
  SHA `8d4224aada1b5c413addda6f59e3a45aef0082955f4bc4a04c756aef07889d87`,
  independently audited PASS, commit `30a2bf0`.
- **Deferred proof-receipt learner:** O1C-0153 seals 1,162 honest historical
  query rows across 17 sources and a causal O1 proposal/update contract with a
  320-B stream-length-independent state and 13,373 trainable parameters. It is
  `GO_IMPLEMENTATION_READY_SCIENTIFIC_RUN_DEFERRED_RESOURCE_GATE`: no scientific
  training, test result, solver speedup, exact core or recovery is claimed.
  [Preflight](research/O1C0153_PROOF_RECEIPT_STREAM_PREFLIGHT_20260722.json) SHA
  `b98574409be7c21fdbbe6c5733001c5ec2c3e85840f167265481e00108925384`.
- **Completed prospective inverse:** corrected O1C-0141 ended naturally at step
  1,784 / 17,968 examples and was scored once on four fresh disjoint anchors ×
  all 256 flips. The output-only target gives sign `502/1024 = 0.490234`
  (95% CI `[0.459193,0.521332]`, one-sided `p=0.744159`), pivot-rank mean
  `130.540`, BCE `0.705113`, bit accuracy `0.512569` and zero exact keys, worse
  than its sealed step-660 baseline on the paired headline metrics. This closes
  only the corrected raw public-output-only inverse head; it does not close
  proof-receipt learning or other attacker-valid O1 architectures. [Result](research/O1C0141_PROSPECTIVE_256_FLIPS_STEP1784_20260722.json)
  SHA `9b3f2018d37d0089ccc7889507c81f4a7d5e6710723082d0d6f9a8daef73e413`;
  [17/17 capsule](runs/20260722_071544_O1C-0141-PROSPECTIVE_prospective-256-flips-step1784-final-v1/RUN.md)
  manifest `5285fe6b4d64d3c5d038ed5b4a969d9ad0dfe996e1ca1cbd3bed35adb5b33aa4`.
- **Latest proof-population result:** `SCRATCH-FULL256-KEY-CLAUSE-EXPORT-A` is
  terminal `RETROSPECTIVE_NO_KEY_ONLY_LEARNED_CLAUSE_EXPORT`. The byte-identical
  `C8` and `C8 AND G3426` streams reproduce transcript SHAs `21480e2c…` and
  `4c596e50…`. Their passive CaDiCaL callbacks observe `119,227` and `119,107`
  complete learned clauses / `3,977,356` and `4,265,209` learned literals, but
  export exactly zero clauses wholly over key variables 1..256: zero checked
  implicates, entropy, recovered bits or keys. Every clause remains attached to
  at least one internal variable. The sharp retained breadcrumb is structural:
  mixed clauses contain as many as `71` key literals in base and `81` under the
  registry; counts at key occupancy >=32 are `40/41`, and >=64 are `1/2`.
  Internal literals were never deleted. Runtime is `295.794601 s`, process peak
  `962,428,928 B`; result SHA is `4f647f05…`, attacker-freeze SHA `9aa9eab3…`.
  Target mask 229 still verifies all eight public blocks and all 3,426 registry
  clauses at `21.3303054383 > 14.6061787979`. H121 is refuted for this exact
  stream. No cap/seed/order/coordinate replay follows; the next paid question
  is one exact A518B K4,4 assumption-core/internal-remainder distiller. Page 23
  remains untouched.
- **Latest direct-domain result:** `SCRATCH-FULL256-REGISTRY-P8-STREAM-A` is
  terminal `RETROSPECTIVE_NO_P8_ACTIVATION_AT_FIXED_HORIZON`. Matched fresh
  persistent CaDiCaL processes visited all 256 Gray-ordered `2^248` cells on
  immutable eight-block `C8` and temporary `C8 AND G3426`. Both arms return
  `0/256` SAT, `0/256` UNSAT, `256/256` UNKNOWN and therefore zero exact cell,
  entropy, bit or key gain. Registry conditioning raises decisions by `11.44%`,
  propagations by `15.19%` and summed native wall by `17.82%` without a terminal
  cell. All 512 rows were attacker-frozen before historical reveal; target mask
  `229` survives, verifies `8/8` public blocks and satisfies all `3,426`
  registry clauses at score `21.3303054383 > 14.6061787979`. Runtime is
  `305.237148 s`, process peak `986,988,544 B`; result SHA is `12d2f4ab…` and
  attacker-freeze SHA `0bfd7a57…`. This closes the exact adapter/upstream/
  formula/seed/horizon tuple without cap, seed, order or coordinate rescue.
  Page 23 is untouched. The next direct experiment changes proof population:
  export exact key-only consequences from existing APPLE8 before constructing
  the more expensive A518B K4,4 distiller.
- **Latest conditional reopen:** `SCRATCH-FULL256-CAUSAL-REGISTRY-BACKBONE-A`
  is terminal `RETROSPECTIVE_NO_BACKBONE_AT_FIXED_HORIZON`. The materially new
  O1C-0110 state contributes all 3,426 chronological score-threshold no-goods /
  9,687,641 literals to temporary APPLE8, but all 512 fresh key-polarity probes
  remain UNKNOWN at the fixed 2,048-conflict horizon: zero SAT, zero UNSAT,
  zero conditioned-bit candidates, zero promoted bits and zero keys. The late
  target survives exactly at score `21.3303054383 > 14.6061787979`, satisfies
  `3,426/3,426` registry clauses and publicly verifies `8/8` blocks. Runtime is
  `929.006164 s`; process peak is `975,208,448 B`, conservative native
  parent+child peak `707,952,640 B`. Result SHA is `dc290a01…`, attacker-freeze
  SHA `23331cff…`. This closes only the exact source/registry/formula/seed/
  horizon tuple. No cap/seed/order rescue follows; a future materially changed
  upstream registry may reopen the byte-identical adapter. Page 23 is untouched.
- **Latest global score conversion:** `SCRATCH-PARENT-CRITICALITY-WALSH-LOCKIN-A`
  is terminal `NO_WALSH_LOCKIN_BUILD_DIRECTION`. Four complete Full256/eight-
  block BUILD targets and 131,072 O1C-0057 candidate forwards finish in
  `341.909940 s` at `200,081,408 B` peak. Primary truth-spin alignment is
  positive on only `2/4` targets; mean alignment is `+0.003440716` versus the
  matched key-rotated control's `+0.030853029`. The primary-control margin is
  negative on every target (`-0.025594/-0.003537/-0.047138/-0.033381`). The
  gate therefore kills CAL/HOLDOUT before any posterior, beam or reveal spend.
  Source SHA is `c7e37d9d…`, result SHA `d44a1106…`, scientific payload
  `3f8eb942…`, applicability fingerprint `b5815d7c…`. This closes exactly the
  12D/4,096-candidate/256-carrier demodulator on the frozen O1C-0057 score, not
  a future materially changed upstream score field. Do not sweep its dimension,
  codebook, direction, block count or calibration.
- **Latest quotient screen:** `SCRATCH-FFQ-ARX-SKETCH-A` is terminal
  `NO_FFQ_ARX_SIGNAL`. On the frozen uniform `2048/256/256` panel, quotient and
  matched raw arm both select `alpha=0`; each has exactly 256.0 bits/key, zero
  compression, zero byte/joint margin over the same public order in all four
  folds, zero top-256 inclusion and zero public verification. The complete fit,
  4,097-candidate ranks and attacker-side beam enumeration finish in
  `146.333186 s` at `257,146,880 B` peak. Result SHA is `35e900f5…`, scientific
  payload `fb767ff8…`, with zero DEVELOPMENT/fresh/Page/sibling/solver/GPU use.
  Close only this exact FFQ evidence fingerprint; do not sweep it.
- **Latest public inverse screen:** `SCRATCH-PUBLIC-ARX-GRAPH-INVERSE-A` is
  terminal `NO_PUBLIC_ARX_GRAPH_INVERSE_SIGNAL`. Both calibration panels choose
  `alpha=0`; primary, per-round lane-destroyed control and public prior therefore
  all score exactly 256.0 bits/key, with zero compression/control margin in all
  four folds, zero top-256 hits and zero verified keys. The exact 483-layer,
  5,248-factor, eight-block Full20 graph completed in `2977.755951 s` at
  `1,619,869,696 B` peak with zero DEVELOPMENT/fresh/Page/sibling/GPU use.
  Scientific payload SHA is `7cbc330d…`; immutable result is
  `research/SCRATCH_PUBLIC_ARX_GRAPH_INVERSE_RESULT_20260721.json`. Close this
  fixed graph student without tuning. Its fixed FFQ successor is also complete
  and terminal; neither public-output field should be swept.
- **Retained irreversible state:** O1C-0109 has consumed Page 22 / lineage 35 exactly once and
  returned the third compounding Full-256 native-clause gain: 267/267 globally
  novel clauses in 0.716391 native wall seconds at 371,752,960 B peak RSS. Raw
  result SHA is `22ec1c6a…`; Page 22 is burned forever. O1C-0110 has atomically
  published the fresh typed Page-23 successor with zero solver work.
- **Latest direct-domain scratch:** `SCRATCH-P8-CAUSAL-STREAM-A` runs one
  persistent CaDiCaL instance per arm through the complete frozen 256-cell P8
  partition in binary-reflected Gray order. Both identity and primary return
  `0/256` UNSAT, `0/256` SAT and `256/256` survivors, hence exactly zero
  certified domain gain, recovered bits or keys. The true cell at mask `196`
  survives both arms. Persistence reverses the isolated diagnostic advantage:
  primary uses `3,927,522` decisions versus `3,179,707` (`+23.52%`),
  `229,935,372` propagations versus `147,870,861` (`+55.50%`) and `3.89x`
  identity's summed native wall time. Classification is
  `NO_PERSISTENT_P8_ACTIVATION` in `80.180698 s` at `133,021,696 B` process
  peak, with zero DEVELOPMENT/fresh/Page, sibling or GPU use. The artifact is
  `research/SCRATCH_P8_CAUSAL_STREAM_RESULT_20260721.json`, scientific payload
  SHA `701c5f1f…`. This exact persistent P8/O1C-0043 conversion is terminal.
- **Previous direct-domain scratch:** `SCRATCH-FROZEN-SCORE-P8-DOMAIN-A`
  partitions the complete Full256 keyspace into 256 cells of `2^248` keys and
  gives every cell 512 requested Full20 CaDiCaL conflicts with all remaining
  key bits unknown. BUILD-0000 returns `0/256` UNSAT and `0/256` SAT for both
  score-neutral identity and the unchanged O1C-0043/O1C-0045 primary, hence
  exactly zero certified domain gain, recovered bits or keys. The early kill
  stops rotations and other targets. Primary nevertheless changes the search
  trajectory from `4,688,681` to `3,769,144` decisions (`-19.61%`) and from
  `58,368,703` to `36,244,774` propagations (`-37.90%`) at essentially the
  same conflict count. Classification is `NO_COARSE_DOMAIN_ACTIVATION` in
  `52.697546 s` at `118,472,704 B` peak, with zero DEVELOPMENT/fresh/Page or
  sibling access. This is not recovery progress; its sole persistent
  continuation is now complete and negative.
- **Latest direct-rank scratch:** `SCRATCH-PUBLIC-BYTE-MANIFOLD-A` completes
  131,072 attacker-computable Full20 candidate blocks and all 128 frozen
  target-left-out byte-rank questions. Primary mean log-rank gain is
  `1.437935437` bits/byte, below the exact public-order control's
  `1.612797237`; every fold loses, for mean relative gain `-0.174861800`
  bits/byte and `0/4` positive folds. Primary geometric rank is `94.488/256`,
  rank-1 count is `0/128`, exact public matches and recovered key bits are zero.
  Classification is `NO_PUBLIC_BYTE_MANIFOLD_SIGNAL`. The deterministic result
  used `216.848591 s` wall, `215.380316 s` CPU and `70,057,984 B` peak RSS with
  zero solver/proof inputs, DEVELOPMENT/fresh targets, Pages, sibling access or
  target traces. This closes exactly the frozen 36D residual-mask/codec field;
  no feature, codec, fill, distance or regularization sweep follows.
- **Previous orthogonal inversion scratch:** `SCRATCH-APPLE-CARRY-MOBIUS-A`
  executes exactly 8,192 attacker-computable RFC 8439 block traces over all 128
  fixed disjoint adjacent key-bit pairs, four public-SHAKE complements and four
  BUILD targets. The degree-2 carry response gains only `0.000785436`
  nat/relation over the training-prior baseline and scores `259/512`; it loses
  to common-mode by `0.001407565` mean NLL and is separated from target
  derangement by only `0.000011027`. Classification is
  `NO_CARRY_MOBIUS_PAIR_SIGNAL` in `3.101103 s` at `63,225,856 B` peak RSS.
  This closes the exact 256-bucket carry-Mobius sensor, pair panel, backgrounds
  and ridge reader without a sweep. It does not close all forward ARX
  interactions. Zero solver/proof/no-good inputs, target traces, DEVELOPMENT,
  fresh targets or Pages were used.
- **Latest inversion scratch:** `SCRATCH-RUP-PUBLIC-PATH-A` is the fixed exact-
  path unary discriminator selected after the coarse router. Exact public
  output `(lane, bit, value)` anchors and
  ordered semantic paths are present for every one of 30,267 nonconclusion
  events, with zero unrooted events, exact O1C-0043 field reproduction and
  exact branch-swap oddness. Nevertheless primary BUILD-LOO NLL is
  `0.686509045` versus identity `0.685181238`, a loss of `0.001327807`
  nat/bit, and only `295/491` active bits are correct. Primary has `0/4`
  positive-gain folds and beats neither +1 coordinate rotation nor destroyed
  path order in any fold. Classification is `NO_TRANSFER` in
  `144.080895 s` at `163,102,720 B`; this fixed 256-bucket public-path sensor
  and ridge reader are retired without a rescue sweep. This is not a theorem
  over every possible unary path representation.
- **Previous independent substrate screen:** `SCRATCH-APPLE-W8-CUBE-PRUNER-A`
  runs twelve exact supplied-cube checks over four BUILD targets. All four
  truth-containing cubes survive, but `0/4` one-bit-corrupted teacher cubes and
  `0/4` public-output-hash cubes are pruned; all forward/reverse conflict
  classes agree and total exact conflicts are zero. Classification is
  `NO_CUBE_PRUNE_SIGNAL` in `9.194796 s` at `56,705,024 B`. This shows no prune
  signal on the exact twelve-cube panel under the fixed depth-30 plus 336-switch
  schedule; it does not exhaust other W8 cube constructors.
- **Previous chronology scratch:** O1C-0117 is
  `SCRATCH_NO_ADVANCE_RESPONSE_WITHOUT_ORDER`. Four BUILD target-left-out folds
  and 2,048 public native branches completed in `53.704088 s` at
  `190,824,448 B` peak RSS. The raw chronological carrier worsens the frozen
  O1C-0114 NLL by `0.000403072` nat/bit and loses to the predeclared +1
  coordinate control by `0.001004144` nat/bit. All four archived O1C-0043
  fields reproduce byte-exactly and branch swap is exact. Chronology changes
  the state relative to identical-inventory sorting, but the exact random
  semantic-phase/two-pole basis is not key-coordinate aligned. It is closed
  before formalization; zero DEVELOPMENT/fresh labels or Pages were consumed.
- **Previous cheap kill:** O1C-0118 tests the simplest remaining raw-order signal:
  signed RUP pivots in first/second-half chronology crossed with parent roles
  `0/1/2/3+`. The four-target scratch completes in `57.443988 s` at
  `146,800,640 B` aggregate peak. Every primary outer fold selects `alpha=0`,
  so primary NLL is exactly the O1C-0114 identity (`0.685181238`) and active
  correctness remains `294/491`. Inventory and +1 rotation both worsen the
  base; this is clean `NO_TRANSFER`, not hidden positive order evidence. All
  four archived fields remain byte-exact; DEVELOPMENT/fresh/Page use is zero.
- **ROI protocol:** reversible BUILD discovery is scratch-first. A new
  representation receives only the minimum correctness checks and matched
  controls needed to answer its mathematical question. It earns a numbered
  formal freeze/capsule, broad test suite and prospective target only after a
  directed BUILD effect beats identity and coordinate/inventory controls.
  Null scratches receive one compact machine-readable breadcrumb, not a full
  publication lifecycle. Irreversible Page burns, secret-label reveals and
  provenance-changing operations retain the existing fail-closed preflight.
  Two consecutive nulls sharing one super-substrate trigger a mandatory
  substrate change; at least every second discovery question must move a key,
  byte, joint-candidate, domain or time-to-hit metric directly rather than only
  refining an internal representation.
- **Latest inversion decision:** O1C-0115 is terminal
  `RETROSPECTIVE_BOUNDARY_NO_LOCAL_DIRECTION`. Across 40 deterministic wrong
  256-bit bases and all 10,280 distinct base/neighbor candidates, the exact
  inverse O1C-0113 scalar has mean repair AUC `0.498175634`, stratified 95%
  `[0.482091500,0.513795713]`; every fixed-radius interval includes 0.5 and the
  block-rotated control is `0.503007291`. The exact truth remains a sharp
  supplied-candidate basin, but scalar repair/hill-climbing is closed.
- **Latest bit-reader result:** O1C-0114 is terminal
  `CONSUMED_DEVELOPMENT_LOCAL_READER_NO_TRANSFER`. The exact 136-byte BUILD-only
  reader transfers only `135/281` active bits (`48.04%`), pooled NLL
  `0.6974881234 > log(2)`. Its predeclared +1 coordinate control reaches
  `155/281` and NLL `0.6880470772`, but BUILD-LOO strongly selects shift 0 and
  rejects a portable offset; no DEVELOPMENT shift sweep is authorized.
- **Latest response-reader result:** O1C-0116 is terminal
  `BUILD_NULL_IDENTITY_PRESERVED`. The exact 16,937-byte composed HAMIR state
  leaves active correctness unchanged at `294/491` but worsens BUILD-LOO mean
  NLL from O1C-0114's `0.685181238` to `0.685724484`; three of four folds select
  `alpha=0`. Identity-erased, target-salted and key-rotated controls also fail.
  This closes only retained H16 active-witness aggregation, not raw chronology.
- **O1C-0114/O1C-0115/O1C-0116 execution:** the one-shot reader completed in 0.041255 s
  at 42,205,184 B after durable prediction freeze; the full landscape
  reproduced in 60.625357 s at 796,131,328 B; HAMIR completed in 16.481279 s at
  133,758,976 B. All used zero solver, Page, fresh-target, GPU or MPS calls.
  Result SHAs are `1113c676…`, `ca32a647…` and `9c9715f5…`.
  O1C-0111/0112/0113 marginal/global directions remain closed; Page 23 remains
  unburned.
- **Retained continuation state:** O1C-0110 publishes 23 chunks / 3,136 unique /
  3,146 occurrences / ten duplicates and a 3,426-identity logical registry.
  Fresh Page 23 is 245/245 certified, SHA `023c1565…`, with exactly 267 clause
  slots. The 24,576-byte bank is `efffdc20…`; variable 241 remains the sole zero
  record. Bundle manifest is `f1b9bd7f…`; Page 23 is unburned.
- **Burned Page 17 input:** 249 clauses / 693,183 literals / 2,773,919 B, SHA-256
  `0c25ce470df0945fb05914bab107ecea05531166575ec88ebf7d15bb9a22fbfd`,
  composed of 9 structural roots + 43 pinned + 197 new debt. It leaves 263
  clause / 906,817 literal / 5,614,689 B headroom; 65 new undominated clauses
  remain explicit nonresident debt.
- **Bounded-memory result:** O1C-0094 is terminal
  `LOSSLESS_NINE_AXIS_COMPRESSION_QUOTIENT`. It reconstructs all 261 clauses and
  witness identities exactly from an 18,034-byte packed retained quotient plus
  at most 11,732 bytes row scratch. Conservative literal-entry compression is
  `756,414→47,514` (`15.9198x`, `93.7185%`). This is representation, not key
  inference or logical variable substitution.
- **O1C-0097 claim boundary:** 255 failure-first actions make 33,243 exact
  probes, while `actual_certified_prunes=0`; direct one-bit crossing remains
  closed. Science gain is the 262 globally novel clauses. There is no key,
  model, closure, posterior or attacker-valid entropy/domain gain. The 263
  occurrences contain 262 unique clauses: indices 6/7 are the sole duplicate,
  identical at 2,859 literals, UB `13.293490727958314`, SHA `d479f133…`.
- **O1C-0092 claim boundary:** `threshold_prunes=261` counts the safe local
  trail-UB prunes that produced the globally novel clauses. The separate
  parent-centered action-crossing counter is `actual_certified_prunes=0`: 255
  failure-first actions made 33,398 exact probes but no realized certified
  action crossing. No key, complete model, closure or attacker-valid entropy/
  domain gain follows.
- **O1C-0098 claim boundary:** zero-call bounded representation/state gain only.
  The new chunk is 262 clauses / 745,152 literals / 2,981,847 B, SHA
  `c5e9c357…`; occurrence 7 exactly duplicates occurrence 6. No fresh science
  clause, key, model, closure, posterior or attacker-valid entropy/domain gain
  follows.
- **O1C-0099 claim boundary:** exactly one native call was consumed; requested
  work is 128, actual/billed work is `null`, `native_result_returned=false` and
  `science_gain=false`. The exact native failure is `decision ownership event
  cap exceeded`. O1C-0097 already used 47,005 ownership events, of which 46,231
  (`98.35%`) were non-claiming foreign assignments. The overflowing event vector
  is audit telemetry and is not read by the scientific operator, but its callback
  exception invalidates all partial state. Import no O1C-0099 clause or bank
  update and never retry Page 17.
- **O1C-0100 claim boundary:** enabling bounded representation/state recovery
  only. The attic, `8100bccf…` bank and `050551fc…` receipt are unchanged; zero
  O1C-0099 science/state output is imported. Fresh Page 18 is 249 clauses /
  669,910 literals / 2,680,827 B, SHA `5d89bbe0…`, admits all 65 residual debt
  clauses and leaves 263 clause slots. It adds no clause, key, model, closure,
  posterior or attacker-valid entropy/domain gain.
- **O1C-0101 claim boundary:** all 264 emitted clauses are globally novel against
  the complete 2,074-clause attic and Page 18. All trail-UB witnesses are strict
  below tau (`13.048284…≤U≤14.603277…<14.606178…`). The separate action crossing
  remains zero; there is no recovered key, model, posterior, certified closure
  in the native result, or attacker-valid entropy/domain reduction.
- **O1C-0102 claim boundary:** the five derived clauses are certified logical
  consequences of the retained score-threshold no-good system, but are not
  native observations or attacker-valid keyspace/entropy reduction. Exactly
  three are resident on Page 19; all five remain in the 2,343-identity novelty
  registry. Preparation adds no key, model, posterior or science call.
- **O1C-0103 claim boundary:** all 265 unique batch clauses have zero intersection
  with the complete 2,343-identity prior registry and Page 19. All 266 witnesses
  are strict below tau (`13.489288…≤U≤14.527068…<14.606179…`). The 84 zero-call
  resolvents are exact consequences inside the retained no-good system, not
  native occurrences, a CNF-entailment claim, recovered key/model/posterior, or
  attacker-valid entropy/domain reduction. Certified action crossings remain 0.
- **Production streaming result:** O1C-0103 observes 25,283 ownership events,
  retains 774 lifecycle rows and compacts 24,509 foreign assignments. All 255
  actions confirm, nine release, 246 tokens remain live and zero pending. Bank
  count grows `349,534→382,714`, exactly matching 33,180 probes, without growing
  retained bank or event state.
- **O1C-0104 claim boundary:** zero-call representation/state preparation only.
  The 84-clause closure and 52-clause overlay are exact consequences in a
  separate proof namespace, not native occurrences. The canonical 16-file /
  9,605,074-byte bundle has manifest SHA `2e784eea…`; Page 20 was fresh at
  publication and is now burned by O1C-0105.
- **O1C-0105 claim boundary:** one call is consumed, but the native process was
  never launched. Exact offline census finds 192/192 native, 3/3 inherited
  derived and 41/52 new derived clauses independently satisfy the grouped-bound
  theorem. Eleven valid pivot-223 resolution consequences do not: resolution
  proof validity is broader than the flat score-no-good input type. This is a
  deterministic interface boundary, not a cryptanalytic negative or data loss.
- **O1C-0106 claim boundary:** zero-call typed-memory/representation preparation
  only. Page 21 is exactly 203 emitted + 3 inherited-derived + 41 new-derived =
  247 active clauses; the real v8/native-equivalent audit passes `247/247` with
  maximum UB `14.605986705470585 < tau=14.606178797892962`, margin
  `0.00019209242237749891`. All eleven non-standalone resolvents remain in the
  immutable logical sidecars but are excluded from ACTIVE only. Registry 2,692,
  bank `c0db45c1…` and receipt `f025fffa…` are unchanged. No new native clause,
  key, model, posterior or attacker-valid entropy/domain gain follows.
- **O1C-0107 claim boundary:** 266 native no-goods are globally novel against
  all 2,692 prior identities. Exact zero-call resolution adds 153 distinct G1
  consequences over pivot 32 and reaches fixed point immediately; 119 subsume
  166 new native clauses. The exact v8 theorem admits 149/153 to ACTIVE and
  excludes indices `1,2,32,55` to sidecar only. The live 24,576-byte bank grows
  by 33,380 observations and changes 255/256 records. There is still no key,
  model, posterior, beam hit, certified action crossing or attacker-valid
  entropy/domain gain.
- **O1C-0108 claim boundary:** zero-call typed-memory preparation only. Page 22
  is 53 emitted + 3 D0 + 41 D1 + 149 D2 = 246 clauses / 688,833 literals /
  2,756,507 B, SHA `18387804…`, with exact 266-clause headroom. All 246 ACTIVE
  rows pass v8; four of 153 new resolvents remain sidecar-only. No new native
  clause, key, posterior, beam or attacker-valid entropy/domain gain follows.
- **O1C-0109 claim boundary:** 267/267 distinct native no-goods are globally
  novel against all 3,111 prior identities; 749,811 literals, aggregate SHA
  `228da2ac…`, requested/actual/billed `128/34/34`. All witnesses satisfy
  `13.765196…≤U≤14.602921…<tau`; 255 confirmed failure-first actions make
  33,569 probes and still zero direct certified crossings. The fixed sidecar
  retains 100/100 hidden local-prunable events, but they collapse to only two
  coordinates, 193 and 196. All 37 one-prunable rows point to bit 0 under the
  pre-truth reader. This is exact one-shot evidence for a hidden local field,
  not 100 bits, a key, posterior, beam hit or attacker-valid entropy reduction.
- **O1C-0111/O1C-0112 claim boundary:** one shared broker-verified historical
  truth object was read only after both score freezes were fsynced. O1C-0111 is
  `0/2`; O1C-0112 primary is `130/255` and none of six fixed diagnostics passes.
  These results add zero attacker-valid key bits, entropy, posterior or beam.
  The first formatting-contract capsule is separately terminal with one physical
  file read but zero broker calls/key bytes; commit `f2477af` fixes and tests the
  contract before an independent refreeze.
- **Immediate decision:** do not tune the terminal graph, FFQ, Walsh, unary-
  backbone or registry-P8 fields. Registry-P8 also leaves all 512 cells UNKNOWN
  at its fixed horizon. Change proof population instead: derive one exact
  key-only learned-clause exporter from existing APPLE8, quantify nontrivial
  256-variable consequences, then either stream those clauses into bounded O1/
  Attic state or early-kill before the costlier A518B K4,4 distiller. In
  parallel, specify a versioned 24/7 O1 supervisor whose fixed encoder/state can
  ingest every future transcript continuously; formula/encoder changes fork or
  replay rather than silently pretending old state is compatible. Page 23 stays
  fresh and is never submitted as a live page.
- **Parent truth:** O1C-0082 consumed fresh Page 8 / lineage 21 exactly once
  and is terminal `PARENT_CENTERED_NOVEL_CLAUSE_GAIN`. The live O(256)
  parent-centered reader returns and confirms `255` one-shot failure-first
  actions, evaluates `33,106` same-parent probes / `66,212` exact child bounds,
  and drives `257` safe trail-threshold prunes. Every emitted clause is new
  both to active Page 8 and to the complete prior causal-attic union: `257`
  clauses / `743,129` literals, aggregate SHA-256 `bcc424b0…`. Native work is
  only `9` conflicts, `512` decisions and `3,209,096` propagations; minimum UB
  is `13.019691682287633 < tau=14.606178797892962`.
- **O1C-0082 claim boundary:** this is the first science-gain result of the live
  centered-priority operator, but not a recovered key or a causal ablation.
  Status is `UNKNOWN`; model/key, certified one-bit crossing, closure and
  attacker-valid entropy/domain gain remain zero. All `255` actions select the
  current lower-UB child for proof mining, never a predicted secret-bit value.
  The combined `256+257=513` clauses exceed the 512-clause active-vault cap, so
  the call stops fail-closed after harvesting the complete emitted set. Page 8
  is burned and must never be retried.
- **O1C-0082 zero-call audit:** every clause contains all `255` action
  coordinates. Positions `1..247` keep original polarity; tail positions
  `248..255` are variables `[100,55,66,153,49,24,90,21]` and cover all `256`
  eight-bit key projections once, plus one distinct all-original-projection
  clause. Agreement counts are exactly
  `247:1,248:8,249:28,250:56,251:70,252:56,253:28,254:8,255:2`. The common
  signed core has `2,764` literals (`247` key + `2,517` internal); `2,870`
  variables are common but `106` switch sign. The `1,024` cube edges / `1,032`
  clause-pairs yield zero non-tautological simple resolvents because each has
  `6..23` other complements (median `10`, mean `12.25`). There is no prefix
  closure, key recovery, tail-free no-good or resolution compression.
- **Common-core bound:** exact grouped `U=18.66656376905567` is
  `+4.0603849711627085` above `tau=14.606178797892962`, so the common core is
  not prunable. Deleting assignments can only increase grouped `U`, excluding
  a certifying subset under the same bound. Canonical core SHA-256 is
  `9aa383f819d1aa4b1216937ee341aa6a773d1d3456e1ea622494ef1a4345ea06`.
  The audit used zero solver/native/target/truth/reveal calls.
- **O1C-0081 mechanism hit:** target-free analysis of the exact retained
  `16,384` events finds raw `d=U0-U1` positive in `15,601/16,384` (`95.2209%`),
  proving strong common mode. Parent-median centering restores
  `8,172/8,172/40` positive/negative/zero balance while preserving a large
  coordinate-associated query-priority peak: variable 185 scores `91.7528`
  versus deterministic permuted-control maximum `3.0907`; temporal
  centered-mean correlation is `0.8538`. This supports a `28,672 B`, O(256)
  query-priority field, not key-bit orientation, entropy reduction or recovery.
- **Archive correction:** the immutable raw result's no-activation label came
  only from a substring scan matching the positive `eligibility_rule`. Corrected
  validator commit `665ea826…` reclassifies the archived evidence with zero
  solver/truth/reveal/refit/MPS/GPU calls; result and capsule bytes are unchanged.
- **O1C-0019:** `BUILD_LOO_NO_TRANSFER`; 2,467.325 s elapsed, 362,528,768 B peak;
  learned policy `-0.271090` bit mean compression. Raw learned reader
  `+0.312764`, raw untrained reader `+0.371233`; learning loses `0.058470` bit.
- **O1C-0022:** `CROSS_COORDINATE_DILUTION`; 70.218 s elapsed, 297,910,272 B
  peak, exact 352-byte vault. K256 int8 compression is `-1.181837` bits; raw,
  normalized and unit-sign K256 arms are also negative.
- **Recovery gate:** no precommitted O1C-0022 raw arm exceeds `120/210` A325 or
  `118/204` A526 complement bits on any post-reveal fold. The true key is absent
  from both residual domains; do not run either backend.
- **Decision:** close the unary O1C-0019 packet/vault field. Do not spend compute
  on O1C-0023, O1C-0025 or O1C-0029 over the same null evidence, and do not tune
  its scale, quantizer, horizon weights, reader or frontier size.
- **Sibling reuse:** A325/W46 and A526/W52 remain unchanged terminal recovery
  engines. Their real recoveries require 210/204 already-correct complement bits;
  those bits are an input contract, not an output of the sibling engine.
- **Closed exact transfers:** A296 `118/61/9/230`, A448/A465 `47/239`, A469
  `56/239`, plus the O1C-0019/O1C-0022 unary full256 bridge.
- **Literal A526 combination completed:** O1C-0035 decoded 1,310,720 exact
  complement candidates in 0.832396 s at 45,989,888 B peak. Across four consumed
  folds and five frozen arms, no top-65,536 beam contains the exact 204-bit
  complement. MAP max is `118/204`; post-reveal oracle beam max is `123/204`.
- **O1C-0036:** the direct eight-block public O1 reader completed on 1,024
  synthetic uniform training keys and 128 unseen sibling BUILD targets with the
  published known complements stripped from deployment input. Mean MAP is
  `102.5/204`, aggregate accuracy `50.2451%`, mean compression `-0.393341` bit,
  and exact top-65,536 complements `0/128`. Close this raw-output reader.
- **O1C-0037:** the first direct O1-to-exact-ChaCha adapter is operational. Exact
  256-bit truth guidance recovers in `5,065 us` with zero conflicts, but the real
  frozen O1 field (`117/256` MAP on the consumed target) gives no recovery and
  key-only guidance cannot repair one wrong hint through 32,768 conflicts.
- **O1C-0038:** the corrected post-reveal ceiling recovers and independently
  verifies the full 256-bit key with `8` O1-ordered bits left unknown: `89`
  conflicts and `135,441 us`. Residual width `9` remains unresolved through
  `32,768` conflicts. This is a mechanism ceiling, not attacker-valid recovery.
- **O1C-0039:** the BUILD-frozen H16/`|J|=0.5` signed proof-clause field transfers
  to both DEVELOPMENT targets: `238/432` (`55.09%`) and `159/279` (`56.99%`),
  pooled `397/711` (`55.84%`) versus key-rotated `52.88%` and factor-rotated
  `49.51%`. Fields are 3,512/2,288 B. Full-256 and residual-9 recovery remain
  `0`; classification `RELATION_TRANSFER_ONLY`.
- **O1C-0040:** complete-candidate scoring closes the direct conversion. Raw
  primary truth ranks are `1905/4097` and `2292/4097`; structural-surprise ranks
  are `1078/4097` and `1461/4097`, while key rotation is much better at
  `107/4097` and `423/4097`. Clause occurrence is structural, not a usable
  target-key objective.
- **O1C-0041:** branch-exclusive antecedent-chain identity restores complete-key
  rank concentration on the consumed panel. BUILD rank-product selects `-1`;
  DEVELOPMENT truth ranks are `80/4097` and `998/4097`, geometric `6.8967%`,
  versus key-rotated `27.0187%` and factor-rotated `16.2556%`. Classification is
  `RETROSPECTIVE_CHAIN_RANK_SIGNAL_WITH_CONTROL_MARGIN`.
- **O1C-0042:** the only fresh replication ranks primary `1371/4097` (`33.46%`),
  key rotation `1399/4097` and factor rotation `3385/4097`. The control margin
  survives narrowly, but the frozen best-quarter gate fails; classification
  `FRESH_CHAIN_RANK_NOT_REPLICATED`. No retry.
- **O1C-0043:** ordered RUP parent-role and original-clause criticality ranks the
  two consumed DEVELOPMENT truths `5/4097` and `91/4097`, geometric `0.52%`,
  versus best control `38.52%`. The unchanged consumed O1C-0042 repeat ranks
  `141/4097` versus key/clause rotations `3623/4097` and `3475/4097`.
  Classification `CONSUMED_PARENT_CRITICALITY_RANK_SIGNAL`.
- **O1C-0044:** exact unchanged fresh replication passes at primary `54/4097`
  (`1.318%`, z `+2.325`) versus key rotation `3567/4097` and clause rotation
  `2972/4097`. One entropy call, reveal after score freeze, independent ChaCha
  verification; classification `FRESH_PARENT_CRITICALITY_RANK_TRANSFER`.
- **O1C-0045:** exact algebraic compilation preserves every frozen score within
  `1.25e-14` and primary rank `54/4097`. Full-256 is still unresolved at 512
  conflicts. On the post-reveal ceiling, internal search closes residual 8 but
  not 9; primary closes 9 in 281 conflicts, while key/clause rotations also close
  9 in 69/129. The factor family expands 8→9, but primary has no control margin.
- **O1C-0046:** key-only scheduling retains all internal observations while
  restricting external choices to 126 key coordinates. Primary width-8/9 work
  falls from `152/281` to `43/87` conflicts, but the matched clause rotation is
  still better at `22/46`; Full-256 remains unresolved. The exact frontier stays
  at 9 bits and greedy local marginal scheduling is closed.
- **O1C-0047:** the unchanged complete-state score ranks consumed truth `1/256`,
  `5/4096` and `50/65536` on nested post-reveal residual cubes W8/W12/W16.
  Width-16 rotations rank `60592/65536` and `43059/65536`; the primary top-256
  beam contains the uniquely verified exact key at rank 50. This is 10.356 bits
  of privileged local search compression, not attacker-valid Full-256 recovery.
- **O1C-0048:** the reversible 63-pair global max-envelope adapter is complete.
  Full-256 is unresolved in all four arms. Exact residual frontiers are
  internal/primary/key/clause `8/9/9/9`; W8 conflicts are `217/75/195/89` and W9
  conflicts are `UNKNOWN/155/331/167`. The frozen global all-arm gate fails
  because frontiers are untied, but primary is pairwise lexicographically better
  than every comparator. This is a consumed specificity breadcrumb, not a
  promoted recovery result.
- **O1C-0049:** the first 630-byte live pair-credit state has run on the same
  consumed target. Full-256 is byte-for-byte unchanged at 513 conflicts and
  10,802 decisions. W8/W9 improve from `75/155` to `65/128` conflicts, but W10
  regresses from `310` to `320`, so the absolute gate fails. All 3,301 Full-256
  tickets closed before the solver's 590 later backtracks, leaving 62/63 group
  credits identical. Close the short-ticket formula, not delayed live credit.
- **O1C-0050:** trail-resident owner eligibility passes its one-call gate. The
  exact W10 key needs `302` conflicts versus frozen static `310` (`-2.58%`) with
  exactly 1,134 state bytes. All 302 backtracks carry conflict credit; seven
  groups differentiate and no assignment/propagation bonus remains. This earns
  one W11 primary call before any rotations or Full-256 promotion.
- **O1C-0051:** the unchanged delayed-primary scheduler does not extend to W11.
  Its sole call returns `UNKNOWN` at `512` conflicts / `513` decisions, so the
  exact gate fails and all six static/rotation/Full256 follow-ups remain unrun.
  Freeing bit 177 flips conflict-owner concentration from `(143,144)` at
  `227→1` to `(59,60)` at `55→382`; close unary group credit as context/sequence
  blind. All four pair masks share one credit while 502/513 decisions repeat;
  test bounded context/action-conditioned per-pattern credit next.
- **O1C-0052:** exact four-action credit also fails W11: `UNKNOWN` at the same
  `512` conflicts / `513` decisions and 12,066,879 propagations. The 2,646-byte
  state genuinely changes 162/448 later selections and differentiates 18 action
  cells across seven groups, but repeated decisions remain `502/513`. Every
  visited cell is penalized; `(59,60)` cycles all four masks with
  `48/50/48/51` conflict-owner undos. Negative undo credit is anti-repetition,
  not localized key evidence. Close it without a scale/group/cap sweep.
- **O1C-0053:** positive deepest-survivor support also fails W11: its only call
  returns `UNKNOWN` at `512` conflicts / `513` decisions and 12,068,568
  propagations. All 512 conflict backjumps apply one `+32` survivor update
  (`16,384` support units), yet only two groups differentiate and just 111
  actions reorder. The same 2,646-byte state is operational, but survival is too
  coarse a causal proxy. A consumed post-result truth view puts 9,472 units on
  true masks and the true mask supported/top in 4/8 active groups; it did not
  close W11 and is not fresh evidence. Close H-DEEPEST-SURVIVOR-SUPPORT-062
  without tuning.
- **O1C-0054:** the independent global factor-bound path is now executed and
  closed. Its unconditional public-only Full256 beam recovers no key, loses the
  true prefix at stage 5 on pair `(9,10)` and finishes at top/minimum Hamming
  `120/116`. The post-reveal W11 queue hits 1,024 unscored pops after 14 forward
  evaluations with zero certified leaves. Exact W12 score rank 5 survives only
  as the breadcrumb: independent factor maxima destroy the required joint
  geometry. Do not tune width, pair order, cap or bound scale.
- **O1C-0055:** exact minimized learned-clause membership is operational but
  all-member `-32` still fails W11: `UNKNOWN` at 512 conflicts/513 decisions/
  12,083,477 propagations. All 512 clauses match live owners, producing 2,684
  members and 2,057 per-clause cell penalties, yet the state again touches only
  18 unique cells/seven groups like O1C-0052. Close indiscriminate negative
  credit.
- **O1C-0056:** exact one-role localization also fails W11: `UNKNOWN` at 512
  conflicts/513 decisions/12,013,641 propagations. Every one of 512 clauses
  selects exactly one current-level owner; 2,150 of 2,662 matched members are
  discarded, with 508 multi-member clauses and zero deepest-level ties. The
  fixed 512 `-32` updates reduce O1C-0055 by 69,836 propagations and 25
  reorderings but still occupy 18 cells/seven groups and are slower natively.
  Close fixed negative deepest/current-owner credit without tuning.
- **O1C-0057:** the unchanged O1C-0043 parent-criticality reader compounds on
  one fresh uniform Full-256 target across 1/2/4/8 public blocks. Primary truth
  ranks are `8/7/1/1` of 4,097, while prefix-8 key/clause rotations rank
  `3581/4037`; prefix-8 truth z is `+5.57888245`. This passes the frozen
  prediction and establishes approximately 12 bits of complete-candidate
  discrimination inside the supplied panel. It is a transferred scorer/orderer,
  not key generation or exact recovery.
- **O1C-0058:** the direct complete-decoy-to-bit conversion is closed on one
  fresh uniform Full-256/eight-block target. The attended base and primary
  prefix-8 synthesis both have `127/256` correct bits; gain is `0`, longest
  correct confidence prefix is `0`, controls have `127/128`, and all 13 public
  candidates match `0/8` blocks. No partial or exact gate passes. Preserve
  O1C-0057's complete-key score; close only attended-best-decoy plus positive
  one-bit-delta vault. A separate crowd-consensus scratch was control-negative
  but is not part of O1C-0058 and does not create a formal consensus closure.
- **O1C-0061:** the corrected one-call joint-sieve baseline is terminal as
  `EXACT_JOINT_SCORE_SIEVE_ACTIVE_NO_RECOVERY`. It records a material safe-bound
  drop before any complete model at requested 512/billed 513 conflicts, but zero
  safe trail prunes and no key. This establishes an active exact bound mechanism;
  O1C-0061 alone is not a search-space-gain result.
- **APPLE-VIEW-0008:** the matched augmentation passes strictly at the same
  requested 512/billed 513 conflicts. Minimum safe upper bound falls
  `24.7944466611→13.1979307788`, below threshold `14.6061787979`; safe trail
  prunes rise `0→6`, decisions fall `9166→4471`, and propagations fall
  `1227877→1178185`. Classification is
  `APPLE_VIEW_0008_STRICT_INCREMENTAL_EFFECT_NO_RECOVERY`: the first certified
  Full-256 trail-pruning/search-branch removal in this line, with no returned key
  and no truth read.
- **O1C-0062/0063/0064 scaling boundary:** none of the three 4K promotions is a
  science result and none is retried. O1C-0062 exposed the native callback/
  teardown defect after about one second. O1C-0063 repaired that lifecycle and
  entered the real Full-256 path for `17.763142674 s`, then most likely reached
  the guarded `736 MiB` ceiling; its old wrapper discarded the underlying cause.
  O1C-0064 preserved the cause exactly and confirms the resource boundary:
  `watchdog_memory` after `29.804627625 s`, observed `1,040,285,696 B` against
  the guarded `1,040,187,392 B` threshold. No key, native result, or truth read.
- **APPLE-VIEW-0009:** the public exact score-aware width-6 grouping artifact is
  positive. It lowers the safe root upper bound from the frozen
  pair relaxation's `269.7472723039718` to `262.68644197084643`, while reducing
  `3,805→2,885` groups, `265,256→176,912` rows and estimated indexed state
  `2,510,008→1,710,776 B`. Exhaustive synthetic completion checks and 10,000
  exact-outward rounding checks pass. This artifact alone is a bound/mechanism
  result; O1C-0065 below supplies its native pruning test. The byte reduction is
  strictly versus the legacy
  pair index, not O1C-0064's independent-factor native: on the same partial
  accounting width-6 adds `1,199,632 B` there and can move the 992-MiB wall only
  indirectly by changing search/pruning.
- **O1C-0065:** the exact width-6 grouping is now integrated into the repaired
  native Full-256 path and has completed its one frozen matched-work call. It
  tightens root UB `292.30611344510277→262.68644197084643`, minimum observed UB
  `13.197930778790159→12.934208247009447`, and shrinks the derived live cache
  `60,456→23,080 B`, but emits the same `6` safe cuts with exactly the same
  `4,471` decisions and `1,178,185` propagations. Native peak RSS is effectively
  unchanged (`388,644,864→386,547,712 B`, contextual). Classification is
  `O1C65_GROUPED_WIDTH6_EFFICACY_RETAINED`: no strict efficacy gain, no key and
  no truth read. Do not repeat the same 512-conflict comparison or promote it
  directly to the known 4K memory wall.
- **O1C-0066:** the bounded episodic score-threshold no-good vault is terminal as
  `EPISODIC_VAULT_OPERATIONAL_TERMINAL`, with positive bounded efficacy before
  the stop. Episode 0 grows the vault from `0→6` clauses / `17,804` literals /
  `71,431 B`; episode 1 grows it `6→12` clauses with `+6` novel clauses,
  `+17,257` literals and one duplicate, ending at `140,483 B`. At the same
  requested 512 conflicts, decisions change `4,471→4,666`, propagations
  `1,178,185→1,230,568`, and minimum UB falls
  `12.934208247009447→7.973483108047071`; peak RSS is
  `388,907,008→389,234,688 B`. Episode 2 stops during `adapter_validation` on
  `joint-score-sieve-v5 soft conflict ledger differs`. That stop is operational,
  not a scientific negative or recovery, and no retry is authorized. Three call
  intents/calls were consumed, two episodes completed, truth was not read and no
  key was returned. Native conflict identities are exact; the generic v8/v5
  failure implies only `solve_conflicts >= 514` / overshoot `>= 2`, beyond the
  unsupported frozen `+1`/513 cap. Exact episode-2 work is unavailable because
  the failure path retained null stdout. Source is
  `881c461c79dc1fd9aa51aed89d3f2a8b298c2284`.
- **O1C-0067:** the correctly billed sealed continuation completes as
  `EPISODIC_VAULT_SATURATED_NO_GAIN`. Its sole lineage-ordinal-3/local-0 call
  requests `512` and observes/bills `514` conflicts. The one fully emitted
  `2,951`-literal clause, SHA-256 `b5da89ef9791d654…`, duplicates the vault's
  zero-based vault index `7` (the eighth stored clause); input/output remain
  `12` clauses / `35,061`
  literals / `140,483 B`. Decisions and propagations fall by `149/38,039`
  versus O1C-0066's last completed episode, while minimum UB rises
  `7.973483108047071→9.111031965569408`. This is an exact reader/seed/horizon
  fixed point with useful retained-work reduction but no novelty, recovery,
  truth or reveal. Source is `865634458ef3f5b01a5881208eb028404b96f135`.
- **O1C-0068:** the one-call forced complementary phase reader completes as
  `EPISODIC_VAULT_COMPLEMENTARY_PHASE_GAIN`. Its sole local-0/lineage-4 phase-0
  call requests, observes and bills `512/512/512` conflicts with zero overshoot.
  It fully emits `195` clauses: `190` are novel, `5` are duplicates and none is
  pending. The vault grows `12→202` clauses, `35,061→599,728` literals and
  `140,483→2,399,911 B`, with SHA-256 `cd523334672dd75c…`. Search records `1,330`
  decisions, `31,944,523` propagations, minimum UB `12.8607806294803` and root UB
  `262.68644197084643`; native wall/CPU are `5.331635/5.925889 s` with
  `397,099,008 B` peak RSS. The complementary reader unlocks a large distinct
  exact-exclusion population and therefore advances the mechanism frontier; it
  is not recovery, UNSAT or global threshold-region exhaustion. Native status is
  `UNKNOWN`; no model, key, truth, reveal, MPS or GPU is used. The formal
  threshold/minimum-UB audit is in the O1C-0068 interpretation note. Source is
  `8446414d73e871de829c182ca4cd5b500e4d9d14`.
- **O1C-0069:** the sole forced-phase-1 composition call completes as
  `EPISODIC_VAULT_ALTERNATING_READER_NO_GAIN`. Local-0/lineage-5 requests,
  observes and bills `512/514/514` conflicts, fully emits one `2,951`-literal
  input duplicate and adds zero novel clauses. The vault remains byte-identical
  at `202` clauses / `599,728` literals / `2,399,911 B`. More decisively,
  conflicts, `4,517` decisions, `1,192,529` propagations, minimum/root UB
  `9.111031965569408/262.68644197084643`, emitted clause, terminal assignment and
  native trace SHA-256 `676386a030ce3dcf…` exactly equal O1C-0067 despite the
  190 extra phase-0 clauses. Passive one-step composition is closed; no model,
  key, truth, reveal, MPS or GPU is used. Source is
  `d6dfc06f3e7d6dfcc29d696829927b132bad23aa`.
- **O1C-0070:** the one-call vault-conditioned phase reader completes as
  `EPISODIC_VAULT_ACTIVE_PHASE_READER_NO_GAIN`. Its frozen `139/116/1` field
  applies `255` polarity calls in sole local-0/lineage-6 work
  `512/514/514`. It emits `0` eligible/novel/duplicate clauses and leaves the
  vault byte-identical at `202` clauses / `599,728` literals / `2,399,911 B`,
  SHA-256 `cd523334672dd75c…`. Versus O1C-0069, decisions fall
  `4,517→2,297`, propagations `1,192,529→1,169,826`, minimum UB rises
  `9.111031965569408→18.846601115977638`, and trace SHA changes from
  `676386a030ce3dcf…` to `5c5fb773ac889d46…`. The field is active, but the
  precommitted key-or-novel-clause gate fails; refute
  `H-VAULT-CONDITIONED-PHASE-074` specifically for phase-only gain. No model,
  key, truth, reveal, MPS or GPU is used. Source is
  `c5ad5c40f0ac84f65d281cf2366d2ca6b6c49a52`.
- **O1C-0071:** the one-call confidence-ranked variable-order reader completes
  as `EPISODIC_VAULT_ACTIVE_RANKED_DECISION_NO_GAIN`. Its sole local-0/
  lineage-7 call requests `512`, observes/bills `513` conflicts, returns native
  status `0`, makes no phase calls and emits `0` eligible/novel/duplicate clauses
  or model. `cb_decide` records `763` calls: `499` nonzero, `264` zero, `255`
  unique variables, `244` redecisions and first fallback at call `256`. Versus
  O1C-0070, decisions fall `2,297→763` (`-66.78%`), but propagations rise
  `1,169,826→91,260,183` (`78.01x`), minimum UB rises
  `18.846601115977638→19.297551436176224` (`+0.45095`) and native wall rises
  `0.316808→14.818087 s` (`46.77x`). Ranks `1..248` form a callback-visible
  stable prefix and are never returned twice; tail ranks
  `249..255` account for all redecisions as `1/3/7/15/31/62/125` extras. This
  proves strong order control but closes static same-sign reassertion as a
  propagation furnace. No model, key, truth, reveal, MPS or GPU is used. Source
  is `66400bc6cc76653fb0a4b2c5bd64af498f4a49d3`.
- **O1C-0072:** the one-call monotone backtrack-release reader completes as
  `EPISODIC_VAULT_BACKTRACK_RELEASE_MECHANISM_WORK_GAIN_NO_RECOVERY`. Its sole
  local-0/lineage-8 call requests/observes/bills `512/512/512` conflicts and
  returns all `255` frozen ranked literals exactly once. All `255` are later
  observed released, then `900` further callbacks delegate to native CDCL;
  redecisions and phase calls are exactly `0`. Against O1C-0071, propagations
  fall `91,260,183→5,763,035` (`-85,497,148`, `15.8354379246x`, or
  `-93.6850%`) while decisions rise `763→1,155`. Minimum UB is
  `19.57599384995442`. The call emits no clause or model and leaves the sealed
  202-clause vault unchanged. This validates removal of the reassertion furnace
  and a bounded causal release mechanism; it is not recovery, entropy reduction
  or a novel-exclusion result. Source is
  `bf1ffaad30ac276c2fcc3b332207c5933bf96443`.
- **O1C-0073:** the sole local-0/lineage-9 release-contrast call completes as
  `EPISODIC_VAULT_CAPACITY_TERMINAL`. The bounded reader validates all `255`
  original/opposite pairs with `255` original releases, `255` hard-opposite
  second decisions, `0` same-signed redecisions, two assigned contrasts safely
  deferred and retained, and no phase calls. It discovers `311` independently
  certified novel exact exclusions (`798,046` literals) plus two duplicates,
  but the imported `202` clauses plus `311` novel clauses equal `513`, exactly
  one beyond the operational `512`-clause archive cap. The run therefore stops
  fail-closed after `179/512` conflicts; no next vault, model or key is archived.
  This is actionable clause evidence but not a persisted gain, recovery, entropy
  reduction, UNSAT or threshold-region exhaustion. Source is
  `a1a447f47b4e7bec833f1148330573fefa8e3119`.
- **O1C-0074:** the four-episode causal-attic stream completes as
  `CAUSAL_ATTIC_STREAM_NOVEL_CLAUSE_GAIN`. All local `0..3` / lineage
  `10..13` calls complete at exact `128/128` requested/billed conflicts, for
  `4/4` calls and `512/512` aggregate billing with no operational failure. The
  complete attic grows `513→550` unique clauses,
  `1,397,774→1,488,224` literals and `515→558` witness occurrences; duplicate
  occurrences grow `2→8`. The active state remains exactly 256 clauses. Episode
  0 rediscovers six inactive attic clauses at indices `202..207`; recurrence
  weighting promotes them and changes the active projection
  `fb7528bf…→ccfad8b3…`. Episode 1 then adds 37 globally novel exact exclusions
  at indices `513..549` and changes the projection to `78696f2b…`. Episodes 2
  and 3 are bit-identical fixed points with minimum UB
  `14.67138759145431`, zero emissions and the unchanged `78696f2b…` state.
  This validates complete-attic/bounded-attention compounding without recovery,
  entropy, UNSAT or global-exhaustion claims. Source/execution is
  `a5f2ad130e2e13c39a5e888f927d86d5fdd68d78`.
- **O1C-0075:** the two-call causal-residency stream completes as
  `CAUSAL_RESIDENCY_STREAM_NO_NOVEL_GAIN`. Local `0..1` / lineage `14..15`
  each request and bill exactly 128 conflicts. Input pages `82b1512a…` and
  `db3acd5e…` are byte-distinct and, with the inherited projection, cover all
  `545/545` undominated clauses with zero remaining residency debt. Both calls
  nevertheless reproduce trace `f64441a2…`, 2,288 decisions, 2,890,144
  propagations, minimum/root UB `14.67138759145431/262.68644197084643` and zero
  prunes/emissions/model, exactly matching O1C-0074 episodes 2/3. The pager is
  mechanically exact; pure rotation is inert at this horizon. Source/execution
  is `1b30cc06b3ab28d94df773cc854a7814af9fb210`.
- **O1C-0076:** the sole local-0/lineage-16 call completes as
  `CAUSAL_FRONTIER_NO_ACTIVATION_NO_GAIN` at exact `128/128` conflicts. It makes
  2,288 decisions and 2,890,144 propagations, leaves trace `f64441a2…`
  unchanged, and records zero substitutions, prunes, emissions, novelty or
  model. The first parent zero is callback 256; all 29 rows are already assigned
  and consumed as 18 falsifying-sign plus 11 rescue-sign skips, with zero
  releases or contrasts. Only five residual variables occur in the 255 parent
  ranked rows; propagation assigned the other 24. Source/execution is
  `f78424e92b1035a07a70350f0ad5666f2c9459e4`.
- **O1C-0077:** the sole local-0/lineage-17 residual-polarity-staging call
  completes as `RESIDUAL_POLARITY_STAGING_MECHANISM_ONLY` at exact
  `128/128` conflicts. Effective originals `-131/+130` return at callbacks
  225/227 and their source contrasts `+131/-130` at 574/576. Both overlay
  states activate and trace changes `f64441a2…→706ad4fa…`; decisions fall
  `2,288→884`, while propagations rise `2,890,144→4,754,555`. Minimum UB
  moves `14.67138759145431→14.656823218163392` but remains above
  `tau=14.606178797892962`, so there are zero safe prunes, emissions, novel
  clauses or model. Page 3→4 means whole-call deltas are reference comparisons,
  but event streams match through callback 224 and first diverge exactly at the
  overlay; the callback-256 residual split moves 18/11→23/6
  falsifying/rescue. This supports the causal intervention primitive, not yet
  cryptanalytic gain. Source freeze/execution are `d4f9b3aa…/8eba8614…`.
- **O1C-0078:** the sole local-0/lineage-18 rescue-prefix call consumes fresh
  Page 5 and requests 128 conflicts, then exits before a native result on
  `backtrack-release guided assignment sign differs`; actual/billed work is
  unknown/`null`, and stdout is empty. The exact throw path requires a historically returned parent
  rank row, and O1C-0078 reaches that parent only after consuming all 11 prefix
  rows. This proves complete-prefix control-flow reachability and parent handoff,
  but not an actual prefix return, zero rescue skips, trace change, prune,
  clause or model. Classification is
  `RESCUE_PREFIX_PREEMPTION_OPERATIONAL_TERMINAL`: operational boundary,
  neither scientific negative nor gain. Page 5 / lineage 18 are burned.
  Source freeze/execution are `ced7e591…/2840824b…`.
- **Threshold audit:** `tau=14.606178797892962` and the historical minimum UB
  `7.973483108047071` share the compiled score metric, units and maximization
  direction, but not statistic or population: the former is a complete-score
  cutoff, the latter O1C-0066 episode 1's minimum over visited partial trails.
  Admissibility makes strict `U(a)<tau` safe only for descendants of that
  particular trail; it does not prove root/global exhaustion. O1C-0077 is
  `14.656823218163392>tau` with zero prunes, O1C-0078 has no bound result, and
  O1C-0080's complete same-parent child population bottoms at
  `18.464862193097684>tau` with zero crossings/prunes. O1C-0066's `7.973...`
  belongs to its own visited-trail population and accompanies seven separately
  recorded realized prunes; it is neither a global certificate nor an
  O1C-0080 child result. O1C-0068 remains untouched at `12.8607806294803`.
- **Apple parallel tracks:** fixed-point/output-fitness descent is closed at
  `-0.484` gained key bits, AUC `0.50572`, and zero recoveries. Independent-carry
  quotienting is also closed: carry rank is 512 and exact key rank 0 on all eight
  Full-256 targets. Two-ended exact local propagation at depth 30 now infers
  3,720–3,850 internal variables per wrong probe but rejects 0/4 because one
  free high carry per each of 336 additions absorbs the contradiction. The
  sparse-switch successor is positive: all 20 wrong candidate/order runs reject
  exactly, and independently replayed conflict certificates need only
  `250–265/336` high-carry identities. The best omits 86 identities; all five
  truth controls remain complete. This is an exact candidate filter, not key
  generation or entropy reduction. APPLE-VIEW-0006 then streams 4,603 exact
  BUILD proof-participation events once into a frozen 1,346-byte state. On four
  disjoint held-out wrong probes its raw order loses to final→early at
  `1,268` versus `1,031` total first-conflict switches, but its independently
  replayed exact certificates are smaller on all four cases:
  `248/248/251/250` versus the best fixed structural
  `251/252/257/255` (aggregate `997` versus `1,015`) and aggregate immediate
  public gain `1,013`. Proof relevance transfers; early scheduling does not.
  APPLE-VIEW-0007 then replaces unary membership with one frozen 113,570-byte
  proof-DAG edge/root/terminal state. Its static strongest-predecessor reader
  fails raw at `1,340 > 1,268 > 1,031` for edge, exact unary and final→early.
  Certificate `1,003` beats fixed `1,015` but loses unary `997` and cannot pass.
  All 28 wrong passes, proof replays, freeze checks and truth controls are exact.
- **Next mechanism:**
  `H-PARENT-CENTERED-PAGE12-ROLLOVER-COMPOUNDING-091`. O1C-0086 supports H090:
  the unchanged live operator adds 202 globally novel exact clauses against the
  complete 830-clause attic without a capacity stop. Ingest all 202 into the
  immutable attic, bind the evolved `658fd285…` bank and derive fresh bounded Page 12
  projection with explicit headroom before any new intent. Then seal parser,
  source, executable/help-smoke, invocation and intent for at most one fresh
  successor call. Page 11 / lineage 24 are burned; no replay, operator change
  or blind cap/RAM growth is authorized. Preserve the efficiency rule: the
  focused static and real preflight gates went directly to O1C-0086 production
  without another comfort-control cycle.
- **Goal correction:** A526 is a retained terminal branch, not the whole research
  objective. Transferable held-out entropy, joint true-key rank, effective
  residual-width and time-to-hit gains now count as real sub-256 progress. A
  relational completion branch may combine O1 scores with exact ChaCha relations
  without first demanding 204 independently correct bits.
- **Constraint boundary:** A513's six bases and A518B's K4,4 frame are equivalent
  solver compilations of the same public relation. They can improve conditioning
  and proof geometry but are not counted as extra independent key constraints.
- **Latest effect-first screens:** direct second-order proof pairs, terminal
  single-bit UNSAT, failed cores, inverse fixed points, one-bit candidate
  neighbors and W8 cells are all negative at their tested surfaces. The final W8
  correlation collapsed from `-0.158165` to `-0.014003` on the unchanged repeat;
  do not scale or reorient it.
- **Active local run:** no solver or production science process is active.
  O1C-0085 is sealed after exactly one completed call; Page 8 / lineage 21,
  Page 9 / lineage 22 and Page 10 / lineage 23 are burned. Immediate work is
  zero-call ingestion of all 23 clauses plus fresh Page-11 projection using the
  `2c0c4ccb…` bank; no O1C-0074..0085 replay, ordinal-10..23 reuse, depth-2
  rescue, residency
  resweep, K/rank/phase/horizon sweep or blind cap/RAM increase is authorized.
  O1C-0053..0056 and the exact
  O1C-0058 rule remain negative and closed. Sibling repositories remain read-only
  and untouched.
- **SOTA target:** an exactly verified uniformly random 256-bit ChaCha20 key is
  the north star; the scored objective is the strongest reproducible
  attacker-valid point reached on entropy, joint rank, effective residual width,
  matched search work or time-to-hit, not a binary `256-or-zero` gate.
- **Latest results:**
  [O1C-0085 result](research/O1C0085_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  [O1C-0085 interpretation](research/O1C0085_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md),
  [O1C-0085 capsule](runs/20260720_170426_298664_O1C-0085_apple8-parent-centered-continuation-v1/RUN.md),
  [O1C-0084 result](research/O1C0084_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json),
  [O1C-0084 interpretation](research/O1C0084_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md),
  [O1C-0084 capsule](runs/20260720_162606_777761_O1C-0084_apple8-parent-centered-continuation-v1/RUN.md),
  [O1C-0083 result](research/O1C0083_APPLE8_CAUSAL_ROLLOVER_RESULT_20260720.json),
  [O1C-0083 interpretation](research/O1C0083_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md),
  [O1C-0083 manifest](research/o1c83_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json),
  [O1C-0082 result](research/O1C0082_APPLE8_PARENT_CENTERED_RESULT_20260720.json),
  [O1C-0082 interpretation](research/O1C0082_APPLE8_PARENT_CENTERED_INTERPRETATION_20260720.md),
  [O1C-0082 capsule](runs/20260720_143008_461948_O1C-0082_apple8-parent-centered-v1/RUN.md),
  [O1C-0081 bound-differential census](research/O1C0081_BOUND_DIFFERENTIAL_CENSUS_20260720.json),
  [O1C-0081 interpretation](research/O1C0081_BOUND_DIFFERENTIAL_CENSUS_20260720.md),
  [O1C-0081 capsule](runs/20260720_130241_O1C-0081_bound-differential-census-v1/RUN.md),
  [O1C-0080 exact-bound result](research/O1C0080_APPLE8_BOUND_CROSSING_RESULT_20260720.json),
  [O1C-0080 interpretation](research/O1C0080_APPLE8_BOUND_CROSSING_INTERPRETATION_20260720.md),
  [O1C-0080 capsule](runs/20260720_124516_O1C-0080_apple8-bound-crossing-v1/RUN.md),
  [O1C-0079 raw decision-ownership result](research/O1C0079_APPLE8_DECISION_OWNERSHIP_RESULT_20260720.json),
  [O1C-0079 zero-call erratum](research/O1C0079_APPLE8_DECISION_OWNERSHIP_ZERO_CALL_ERRATUM_20260720.json),
  [O1C-0079 interpretation](research/O1C0079_APPLE8_DECISION_OWNERSHIP_INTERPRETATION_20260720.md),
  [O1C-0079 capsule](runs/20260720_085738_O1C-0079_apple8-decision-ownership-v1/RUN.md),
  [O1C-0078 rescue-prefix result](research/O1C0078_APPLE8_RESCUE_PREFIX_PREEMPTION_RESULT_20260720.json),
  [O1C-0078 interpretation](research/O1C0078_APPLE8_RESCUE_PREFIX_PREEMPTION_INTERPRETATION_20260720.md),
  [O1C-0078 capsule](runs/20260720_065505_O1C-0078_apple8-rescue-prefix-preemption-v1/RUN.md),
  [O1C-0077 residual-polarity-staging result](research/O1C0077_APPLE8_RESIDUAL_POLARITY_STAGING_RESULT_20260720.json),
  [O1C-0077 interpretation](research/O1C0077_APPLE8_RESIDUAL_POLARITY_STAGING_INTERPRETATION_20260720.md),
  [O1C-0077 capsule](runs/20260720_025550_O1C-0077_apple8-residual-polarity-staging-v1/RUN.md),
  [O1C-0076 causal-frontier result](research/O1C0076_APPLE8_CAUSAL_FRONTIER_RESULT_20260720.json),
  [O1C-0076 interpretation](research/O1C0076_APPLE8_CAUSAL_FRONTIER_INTERPRETATION_20260720.md),
  [O1C-0076 capsule](runs/20260720_013632_O1C-0076_apple8-causal-frontier-v1/RUN.md),
  [O1C-0075 causal-residency result](research/O1C0075_APPLE8_CAUSAL_RESIDENCY_STREAM_RESULT_20260720.json),
  [O1C-0075 interpretation](research/O1C0075_APPLE8_CAUSAL_RESIDENCY_STREAM_INTERPRETATION_20260720.md),
  [O1C-0075 capsule](runs/20260720_002724_O1C-0075_apple8-causal-residency-stream-v1/RUN.md),
  [O1C-0074 causal-attic stream result](research/O1C0074_APPLE8_CAUSAL_ATTIC_STREAM_RESULT_20260719.json),
  [O1C-0074 interpretation](research/O1C0074_APPLE8_CAUSAL_ATTIC_STREAM_INTERPRETATION_20260719.md),
  [O1C-0074 capsule](runs/20260719_231823_O1C-0074_apple8-causal-attic-stream-v1/RUN.md),
  [O1C-0073 release-contrast result](research/O1C0073_APPLE8_VAULT_RELEASE_CONTRAST_RESULT_20260719.json),
  [O1C-0073 capsule](runs/20260719_215617_O1C-0073_apple8-vault-release-contrast-v1/RUN.md),
  [O1C-0072 backtrack-release result](research/O1C0072_APPLE8_VAULT_BACKTRACK_RELEASE_RESULT_20260719.json),
  [O1C-0072 capsule](runs/20260719_204421_O1C-0072_apple8-vault-backtrack-release-v1/RUN.md),
  [O1C-0071 ranked-decision result](research/O1C0071_APPLE8_VAULT_RANKED_DECISION_RESULT_20260719.json),
  [O1C-0071 interpretation](research/O1C0071_APPLE8_VAULT_RANKED_DECISION_INTERPRETATION_20260719.md),
  [O1C-0071 tail-cascade analysis](research/O1C0071_RANKED_DECISION_TAIL_CASCADE_ANALYSIS_20260719.json),
  [O1C-0070 vault-phase reader result](research/O1C0070_APPLE8_VAULT_PHASE_READER_RESULT_20260719.json),
  [O1C-0070 interpretation](research/O1C0070_APPLE8_VAULT_PHASE_READER_INTERPRETATION_20260719.md),
  [O1C-0070 truth-free target-specific vault-phase analysis](research/O1C0070_TARGET_FREE_VAULT_PHASE_ANALYSIS_20260719.json),
  [O1C-0069 alternating-reader fixed point](research/O1C0069_APPLE8_ALTERNATING_READER_RESULT_20260719.json),
  [O1C-0069 interpretation](research/O1C0069_APPLE8_ALTERNATING_READER_INTERPRETATION_20260719.md),
  [O1C-0068 complementary-phase gain](research/O1C0068_APPLE8_COMPLEMENTARY_PHASE_RESULT_20260719.json),
  [O1C-0068 interpretation](research/O1C0068_APPLE8_COMPLEMENTARY_PHASE_INTERPRETATION_20260719.md),
  [O1C-0067 sealed-vault fixed-point result](research/O1C0067_APPLE8_EPISODIC_VAULT_CONTINUATION_RESULT_20260719.json),
  [O1C-0067 interpretation](research/O1C0067_APPLE8_EPISODIC_VAULT_CONTINUATION_INTERPRETATION_20260719.md),
  [O1C-0066 episodic-vault terminal result](research/O1C0066_APPLE8_EPISODIC_VAULT_RESULT_20260719.json),
  [O1C-0065 exact width-6 native result](research/O1C0065_APPLE8_WIDTH6_GROUPED_SIEVE_RESULT_20260719.json),
  [O1C-0064 exact memory boundary](research/O1C0064_APPLE8_CROSSBLOCK_SIEVE_4K_RESOURCE_FIX_RESULT_20260719.json),
  [APPLE-VIEW-0009 exact grouped bound](research/APPLE_VIEW_0009_EXACT_GROUPED_BOUND_RESULT_20260719.json),
  [O1C-0063 watchdog diagnosis](research/O1C0063_RESOURCE_WATCHDOG_DIAGNOSIS_20260719.md),
  [APPLE-VIEW-0008 matched Full-256 pruning](research/apple_view_8/apple_view_8_matched_result.json),
  [O1C-0061 joint-sieve baseline](research/O1C0061_MULTIBLOCK_JOINT_SCORE_SIEVE_SOFT_STOP_RESULT_20260719.json),
  [O1C-0058 multi-block bit-vault close](research/O1C0058_MULTIBLOCK_BIT_VAULT_GRADIENT_RESULT_20260719.md),
  [O1C-0057 multi-block rank transfer](research/O1C0057_MULTIBLOCK_PARENT_CRITICALITY_RANK_RESULT_20260719.md),
  [O1C-0056 clause-role close](research/O1C0056_CLAUSE_ROLE_CREDIT_SCREEN_RESULT_20260719.md),
  [O1C-0055 learned-clause all-member close](research/O1C0055_LEARNED_CLAUSE_CREDIT_SCREEN_RESULT_20260719.md),
  [O1C-0054 global factor-bound close](research/O1C0054_GLOBAL_FACTOR_BOUND_SCREEN_RESULT_20260719.md),
  [O1C-0053 deepest-survivor W11 close](research/O1C0053_DEEPEST_SURVIVOR_SUPPORT_SCREEN_RESULT_20260719.md)
  and [APPLE-VIEW-0007 static proof-edge close](research/apple_view_7/apple_view_7_report.md).

## Headline

The program is now transfer-first, effect-first and joint-aware. A296/A448/A465/A469 were
real but representation-level projections; their nulls close those projections,
not the native W52 architecture. The complete O1C-0019/O1C-0022 all256 chain
also ran and is negative. The best post-reveal O1C-0022 raw arm still misses at
least 90 of 210 A325 complement bits and 86 of 204 A526 bits. O1C-0035 now freezes
the exact 204-bit completion frontier feeding the unchanged W52 backend. That
factorized branch remains active. O1C-0037 now closes simple key-phase-only CDCL
guidance on the frozen unary field, while O1C-0038 proves that the unchanged exact
relation can complete an O1-ordered residual width of eight in `135,441 us`.
O1C-0039 now answers the first H-RELATIONAL-037 subquestion positively: a tiny
attacker-valid signed proof field transfers at `55.84%` pooled relation accuracy
on both held-out keys. O1C-0040 shows why that did not reduce search: the raw true
complete execution is near median among decoys, and the fixed surprise correction
is dominated by key rotation. The exact occurrence reader is now closed. The
branch-exclusive O1C-0041 successor then ranks the two consumed true keys
`80/4097` and `998/4097` with geometric fraction `6.90%`, beating both endpoint
rotations. O1C-0042 tests its unchanged prospective transfer and answers no:
rank `1371/4097` retains a small control margin but misses the frozen top
quarter. The frontier moves from unordered unique leaves to ordered parent-role
and clause-criticality factors without tuning the closed reader. O1C-0043 makes
that move concrete: frozen Development ranks `5/4097` and `91/4097` beat both
endpoint controls, and the unchanged consumed O1C-0042 repeat ranks `141/4097`.
That earned exactly one prospective replication. O1C-0044 answers yes at
`54/4097` with both rotations in the bottom third. The
O1C-0045 exact compiler then turns that score into local factors. The factor
family expands the consumed residual ceiling from eight to nine bits, but both
rotations beat primary. O1C-0046 removes internal variables from external
branching: primary work improves 3.5x/3.2x at residual 8/9, yet the clause
rotation with the identical key-decision set remains faster. The loss is
therefore not only internal-variable competition; local greedy marginals do not
carry the global rank orientation into search. Preserve the global score and
change the handoff geometry, not the reader, target or conflict cap. O1C-0047
now proves why: the unchanged global score places truth at rank `50/65536` on a
complete W16 cube while both rotations are in the bottom third. Its top-256 beam
contains and independently verifies the exact key. The remaining problem is no
longer whether this consumed score has local joint information; it is how to
approximate that complete-state order before the 240-bit complement is known.
O1C-0048 supplies the first live global approximation. Its disjoint pair
envelope does not recover Full-256 and misses the frozen all-arm gate, yet it
restores primary ordering over both rotations at W8 and W9 while expanding the
internal W8 frontier to W9. This is the exact point to introduce live causal
credit: preserve the ordering, remove the static pair scheduler's extra work,
and keep the next comparison pairwise-lexicographic and frozen in advance.
O1C-0049 performs that smallest live update. It cuts W8/W9 work by 13–17% but
loses at W10 and leaves Full-256 exactly unchanged. The state telemetry explains
the failure without a sweep: action tickets expire at the next decision, while
all Full-256 backtracks arrive later. The next adapter changes only this causal
horizon by retaining a bounded eligibility trace across advances.
O1C-0050 makes that repair and reduces exact W10 work from 310 to 302 conflicts,
but O1C-0051 stops `UNKNOWN` at the unchanged W11 cap. The dominant conflict
owner reverses from `(143,144)` to `(59,60)` when bit 177 joins the residual.
O1C-0052 then separates every mask and changes 162 live choices, but remains
`UNKNOWN`; all visited cells are penalized and repeats stay 502/513. Delayed
unary and negative exact-mask credit are therefore closed. The distinct next
operator rewards the deepest action that survives each conflict backjump.
O1C-0053 executes that operator and still returns `UNKNOWN` after 512 conflicts.
Its 512 positive updates reorder 111 actions but differentiate only two groups,
so trail survival is closed as the causal proxy. Exact learned-clause/first-UIP
antecedent membership is the next causal discriminator. O1C-0054 executes the
parallel global-prefix path independently: the unconditional public Full256 beam
loses truth at pair stage 5 and the post-reveal W11 queue certifies zero leaves
under its frozen cap. The separable factor-max envelope is therefore closed too.
O1C-0055 then installs exact learned-clause membership. Every conflict supplies
matched live owners, but penalizing all of them again reaches only the same 18
cells/seven groups as O1C-0052 and remains `UNKNOWN`. Exact membership is kept;
collective negative blame is closed. O1C-0056 then selects exactly one deepest
owner for every matched clause. All 512 selections are uniquely current-level,
including 508 clauses with multi-owner fan-out, but W11 remains `UNKNOWN` and
the same 18 cells/seven groups persist. Localization is solved; fixed negative
conflict credit is not useful enough. Close it without tuning and defer any
outcome/utility-conditioned successor. O1C-0057 then executes the higher-ROI
public-evidence path and transfers decisively: the unchanged parent-criticality
reader moves fresh complete-key truth from rank 8/4,097 on one public block to
rank 1/4,097 on four blocks and retains rank 1 on eight. Prefix-8 rotations fall
to 3,581/4,097 and 4,037/4,097, while truth reaches z `+5.57888245`. This is the
first prospective multi-block compounding of the complete-candidate score and
approximately 12 bits of discrimination inside the supplied panel. It does not
generate that panel or recover the key. The direct next step is therefore to
apply the frozen prefix-8 scorer to attacker-generated partial assignments or
bounded exact-search branches, not to enlarge another decoy panel. O1C-0058
tests the simplest local conversion first: one-bit finite differences around the
best eight-block decoy. It leaves primary at the base's `127/256` correct bits,
with gain `0`, confidence prefix `0` and `0/8` public-block matches for every
candidate. The complete-key scorer remains valid. The supplied-panel optimum
has two locally score-improving primary directions, but those flips do not align
with truth. Close only this attended-base positive-delta rule; crowd/elite
consensus is outside the formal O1C-0058 run. O1C-0061 now supplies the exact
joint-CNF bound baseline: material pre-model bound progress, but zero trail
prunes and therefore no standalone search-space-gain claim. Its matched
APPLE-VIEW-0008 augmentation retains the same target, potential, threshold and
requested/billed work while making redundant public P20 units and
`P_b = P_0 + (Z_b - Z_0)` key-lane consequences explicit. It crosses the safe
bound below threshold and removes six live trail branches, with decisions down
`9166→4471`. This is certified Full-256 pruning, not key recovery. The
O1C-0062→0064 promotion chain localizes its 4K failure to native memory growth;
APPLE-VIEW-0009 supplies the distinct tighter/smaller bound and O1C-0065 now
closes its standalone native test: bounds/cache improve, but the same six cuts
and identical search work remain. O1C-0066 then makes those cuts persistent
across fresh solvers and establishes positive bounded efficacy before its
operational terminal: the vault reaches 12 clauses after six new clauses in
each completed episode, episode 1 lowers minimum UB to `7.973483108047071` and
changes the search trajectory at the same requested 512 conflicts. Episode 2
stops only because adapter validation rejects the raw soft-conflict ledger; it
is neither a scientific negative nor recovery. Native identities are exact; the
failure localizes to an unsupported `+1`/513 soft-limit cap, with exact work lost
because stdout was not preserved. Fix stdout and adopt an honest actual-observed
ledger with hard process/time/RSS caps target-free before any distinct non-replay
O1C-0067 continuation. O1C-0067 now completes that continuation and emits only
the already stored zero-based vault-index-7/eighth clause. The 12-clause vault
still reduces decisions
and propagations versus the parent, but adds no novelty and raises minimum UB.
Close this exact reader/seed/horizon; change to complementary phase selection or
another explicit reader operator rather than replaying or blind-scaling it.
O1C-0068 performs that one complementary call at exact `512/512/512` billing and
unlocks a sharply distinct population: 190 novel fully emitted exclusions plus
five duplicates grow the vault from 12 to 202 clauses and from 140,483 to
2,399,911 bytes. This is a meaningful exact-exclusion mechanism frontier, not a
model, recovery, UNSAT or global-exhaustion result. O1C-0069 then executes the
sole gated forced-phase-1 composition call and adds no novelty. Its whole native
phase-1 trace exactly returns to O1C-0067—same 514 conflicts, 4,517 decisions,
1,192,529 propagations, bounds, emitted duplicate, terminal assignment and trace
hash—despite 190 extra imported clauses. Passive storage is not active reading.
O1C-0070 then applies the derived `139/116/1` field exactly once. It changes the
native trace and reaches `2,297` decisions, `1,169,826` propagations and minimum
UB `18.846601115977638`, but emits no clause or key. This proves active steering
without gain. O1C-0071 then applies confidence-ranked `cb_decide` order exactly
once. Decisions fall to `763`, but all `244` redecisions form the exact
seven-rank `1/3/7/15/31/62/125` tail cascade, pushing propagations to
`91,260,183` and native wall to `14.818087 s` without a clause/model. Close
static same-sign ranked reassertion. O1C-0072 then consumes that same immutable
rank monotonically and returns every literal at most once. Its one lineage-8
call records `255` once-returns, `255` guided releases, `900` zero fallbacks and
exactly zero redecisions. Propagations fall to `5,763,035`, a
`15.8354379246x` (`93.6850%`) reduction from O1C-0071, at `1,155` decisions.
This validates furnace removal and bounded one-shot causality, but zero clauses,
no model and no key mean no recovery or entropy claim. O1C-0073 then applies the
release-gated hard opposite once for all 255 coordinates and discovers 311 novel
exact exclusions in 179 conflicts. Only the 512-clause archive cap stops it:
`202+311=513`, while literal and byte envelopes still fit. Preserve the complete
evidence in O1C-0074's causal attic and project a deterministic bounded active
reservoir with real headroom; do not retry/replay O1C-0073 or ordinal 9.
O1C-0074 now executes four exact 128-conflict episodes with that split. Episode
0's six global duplicates promote six previously inactive clauses; episode 1
then adds 37 globally novel exact exclusions. The complete attic reaches 550
unique clauses / 558 occurrences while live residency remains 256. Episodes 2
and 3 are bit-identical at active SHA `78696f2b…`, minimum UB
`14.67138759145431` and zero emissions, so replay is closed. Preserve this
positive recurrence-to-attention-to-novelty chain. O1C-0075 then rotates two
fresh K256 pages whose combined history covers all 545 undominated clauses with
zero debt, yet both exactly reproduce the same decisions, propagations, bounds,
trace and zero-emission outcome. Pure residency rotation is closed. Preserve
the pager evidence. O1C-0076 then proves the parent-zero frontier arrives after
all 29 rows are assigned and makes no substitution. Move the two ranked rescue
polarities upstream of propagation on fresh Page 4; retain the exact 11-row
preemptor only as the next escalation.
O1C-0077 performs that two-row staging once. All four original/contrast events
return, the first divergence is exactly callback 225, trace changes to
`706ad4fa…`, and the callback-256 split moves from 18/11 to 23/6
falsifying/rescue. It still emits zero prune/clause/model. Close the two-row
operator and execute the unchanged sealed 11-row prefix once on fresh Page 5;
do not refit it to the six post-result rescues.
O1C-0078 consumes that exact Page-5/lineage-18 prefix call, reaches its inherited
parent after all 11 rows, then terminates on a backtrack-release sign mismatch
before native stdout/result. Proven is returned-ever/unreleased proposal history
plus a disappearing opposite-sign assignment; stdout does not identify its
source. Missing nested ownership is the strongest code-path inference. Page 5
is burned; test ownership synthetically and derive fresh Page 6 / lineage 19
without importing nonexistent output. This is an operational boundary, not a
science null or gain.
O1C-0079 repairs that boundary and consumes Page 6 / lineage 19 once. All `549`
proposals bind and release; `547` confirm and tokens 75/110 retire unobserved
before later `+108/+112` are correctly foreign token 0. The unchanged prefix
consumes 11 rows, binds/releases nine, skips two preassigned falsifying and zero
rescue. Corrected axes are operational `true`, qualified prefix `true`, science
`false`; the raw false classification is preserved and corrected additively by
zero-call erratum. Minimum UB `18.742222666780805` stays
`4.136043868887843` above threshold with zero prune/clause/model/key. Close this
prefix path and design exact same-parent one-bit bound crossing on fresh Page 7.
In parallel APPLE-VIEW-0005 finds the first exact sparse carry certificate:
250 of 336 high-carry identities suffice to reject a complete wrong key on the
fixed matrix, with independent proof replay. APPLE-VIEW-0006 then performs the
held-out transfer instead of more same-target pruning. Its 1,346-byte frozen
frequency/recency state loses raw stopping position (`317` switches per probe),
but yields smaller replayed proof cores on every held-out case and beats the best
fixed structural certificate aggregate `997` versus `1,015`. The transferable
object is proof membership. APPLE-VIEW-0007 then makes sequence explicit with a
113,570-byte edge state and one frozen strongest-predecessor reader, but loses
raw at `1,340` versus unary `1,268` and fixed `1,031`. Its certificate `1,003`
beats fixed `1,015` yet loses unary `997` and cannot pass. A repeated zero-edge
root lands at position 335: static/global path credit is insufficient. O1C-0053
now also closes the cheap live-survival proxy, so the convergence point is exact
conflict-antecedent attribution, not an Apple or credit-weight rescue sweep.

`O1C-0030` finalized from source commit `e7c1bf5` on the four already-consumed
full-round BUILD FAPs. Its precommitted same-coordinate exact-frontier lamp does
not pass: primary mean compression is `-0.680620` bit/key, it trails cumulative
replacement in every fold by `-0.582832` mean bit, and none of the four exact
top-65,536 frontiers contains the key. The deranged-confidence control reaches
`+0.779642`; that is a control win which contradicts local hard attachment, not
cryptanalytic evidence. The complete frozen run took 7.455637 measured seconds
at 62.70 MiB peak and repeated without replay. Preserve the narrow active-row
breadcrumb only; move confidence routing global/live after authoritative packet
deltas exist rather than sweeping this diagonal again.

`O1C-0029` remains source-frozen at `22d417c` but is parked and unrun. It changes
only the hot readout of the now-authoritative null O1C-0022 packet field, so it
cannot be the next paid recovery experiment. Preserve the implementation for a
future positive evidence field.

`O1C-0028` is finalized from source commit `17c02df` with capsule manifest
`aab7484b36b4a7c6e59ad556d41f44fbb88477b2f3f1f45270c0685e7a16ce09`.
One complete synthetic 256-coordinate H64/H65/H96 packet ledger is canonically
transposed into three `float32[3,256]` horizon-major groups and consumed once by
a self-describing 25,128-byte V2 state. Sixty-four fresh allocations, reversed
packet order, complement, permutation, independent complex128 reference and
serialization controls all pass. Two factory-bound readers query the identical
state with zero replay or writes; all 13 evidence/addressing/basis-changing
operators require cold replay.

The formal capsule completes in 0.143779 seconds, with 0.123936 measured wall,
42.8125 MiB peak RSS and no failed budget. A pure-stdlib wire codec is byte-exact
against the immutable O1C-0019 packet producer while leaving Torch and the legacy
controller stack unloaded. The V2 basis fixes the one-ULP allocation-dependent
V1 recurrence by freezing every float32 rounding point and prefixing serialized
state with basis SHA `75b0c13e...`; V1 bytes require one cold migration and are
never reinterpreted. This is synthetic transport/state/routing validation only:
it contains no ChaCha20 evidence and claims neither signal nor key recovery.

`O1C-0027` is finalized from source commit `f47a6da` with capsule manifest
`1361823ceb8711090b4773fd8409ced7123e490b71c30a2a9e41c5ec205c2023`.
It consumes a complete 384-group, three-wavelength, all-256 evidence field once
into exactly 25,096 persistent bytes per state, independent of stream length.
Four slot/temperature readers then query the same final state with zero stream
reingestion and zero state writes. Rechunking is byte exact, branch swap negates
slots and readouts exactly, direct complex128 reference error stays inside the
derived float32 bound, and encoder/kernel/phase basis changes correctly require
replay.

The four hot readers are not merely differently scaled copies: their minimum
pairwise RMS after normalization is `0.0816628445`, while a deliberately
collapsed slot bank gives only `1.23956887e-16` and is rejected. Scientific work
is 4,131,840 production resonator-cell updates; the measured path takes 0.094719
wall seconds at 39.390625 MiB peak RSS with no target, label, entropy, solver,
GPU, MPS or sibling access. This validates the constant-streaming parameter
boundary: reader weights and temperature are hot; encoder, recurrence and phase
basis remain cold. It is a synthetic mechanism result, not ChaCha signal or key
recovery. The next light bridge must feed O1C-0022-compatible causal packets into
this unchanged state and bind O1-O-selected reader operators without bypassing
the W52/O1C-0019/O1C-0022 lifecycle.

`O1C-0025` is source-frozen at `b008e21` as an `INSTRUMENT` only. It is the exact
logit-native global 256-bit frontier: ranking uses common-power-of-two integer
units of the absolute binary64 natural logits themselves, never rounded sigmoid
probabilities or rounded `/ln(2)` penalties. The fixed O1C-0022 handoff validates
the complete 57,344-byte `float64[4,7,256]` prediction tensor and selects exactly
the K256 `quantized_int8_vault` 2,048-byte `float64[256]` slice.

The lifecycle chain is supplied capsule manifest to artifact index to O1C-0022
prediction freeze to O1C-0019 prediction freeze to the public target. Candidate
limit is fixed at 65,536. Fourteen focused plus eighteen neighboring tests pass
(32 tests / 80 subtests). A non-formal 65,536-candidate CPU smoke completed in
`0.937653` wall seconds at `44,384,256` B peak RSS. No scientific run, target,
result or attempt was reserved, and no signal claim follows from this source
freeze. The constructor proves internal consistency of the supplied chain; the
future formal caller must still resolve the authoritative finalized O1C-0022
capsule through `RunCapsuleManager`.

`O1C-0026` now has a source-frozen conditional proxy instrument at `0af57fb`.
The v2 reader keeps a dedicated self-touch lane plus 15 off-diagonal CountSketch
buckets, globally divides the touch field by `sqrt(256)`, binds it bilinearly to
eight proof-context buckets and emits 768 features per coordinate. A fixed
all-256 derangement supplies the pair-identity control; polarity-odd additive and
polarity-even common-mode arms are dimension/work matched. Scale-invariant ridge
weights have alpha folded in, so one reader plus its 256 logits is exactly
`6,144 + 2,048 = 8,192` bytes.

The label-free replay over all four immutable BUILD FAPs emitted primary plus
shuffle `1024x768` matrices in `1.609594` wall seconds at `105,955,328` B process
peak RSS. Their RMS ratio is `1.008770`, cosine `0.027591`, and they are identical
only in the 85 genuinely branch-empty rows. Raw self-touch is `4.87x` denser and
`8.82x` stronger than one off-diagonal cell, justifying retention without letting
it dominate the matched control. Thirteen focused and 42 neighboring tests pass
(55 total, one optional native integration skip); Ruff, Mypy, JSON and pycompile
are green. This is structural/resource evidence, not a label fit or key signal.

O1C-0026 remains unreserved and may activate if and only if authoritative
finalized O1C-0023 selects `proof_ancestry_pair_residual_v1` after the O1C-0022
all-real-primary-null branch. A future null closes only
`fap_ancestry_touch_bilinear_proxy_v2`, never parent R07 or every interaction in
the 330D FAP. It cannot bypass the W52/O1C-0019/O1C-0022/O1C-0023 sequence.

Its conditional one-shot runner is now source-frozen at `7855492` with config
`configs/proof_ancestry_pair_residual_run_v1.json`. If selected, it opens exactly
4 BUILD and 0 DEVELOPMENT FAPs, executes 64 ridge fits, 4,927,488 alpha-bit and
4,096 diagnostic-bit evaluations, and loads four persisted 6,144-byte primary
weight vectors into transient 8,192-byte streaming states over 1,024 coordinates.
Their four 2,048-byte logit vectors are then persisted and reloaded for scoring;
projection scratch has a hard 16,384-byte ceiling. The synthetic lifecycle verifies 120 indexed
artifacts (121 files including the index); 23 focused tests pass. Result JSON is
candidate-only: only completed operational metrics after semantic graph, source
and budget verification may close the exact proxy instance. Operational,
stopped or publication failures close nothing and never replay science.

`O1C-0024` is finalized from source commit `36133bc` with capsule manifest
`44d2f75b53c7f0d0f08a431a12ee6bc90d24b860ef6d7de9218b34b535250c3f`.
It replaces the misleading assumption that the old least-uncertain 16-bit cube
was a global beam: exact integer-scaled subset penalties now emit the true global
factorized top-K over all 256 coordinates in `O(K log K)`. Exhaustive widths
3/6/10 match exactly; a standard 20-round synthetic target is recovered at global
rank four while the matched two-bit cube cannot contain it, and wrong-nonce plus
output-flip controls remain null.

The burned O1C-0016 target-0000 frontier contains 65,536 unique score-ordered keys
and no exact match. MAP is Hamming 117; the best global candidate is Hamming 110 at
rank 15,405, while the complete legacy 16-bit cube has an oracle Hamming floor of
108 but still cannot contain the key. The top-K score band is only
`-251.968003` to `-251.975124` log2 probability, so this is a decoder/mechanism
milestone and a flat-posterior null, not cryptanalytic evidence. The full run took
2.438 CPU / 2.454 wall seconds at 109.922 MiB peak RSS. Its candidate bytes and
scores froze before one selected reveal read; one selected evaluation read
followed, the 680-member source capsule was never scanned, and all 28 final capsule
members verify.

`O1C-0023` is source-frozen at `aa17eed` without starting or reserving an
attempt. It verifies the authoritative complete O1C-0022 publication down to its
exact 384-artifact lifecycle, four 352-byte K256 states, result, metrics, source
ancestry and recomputed resource gates before emitting one canonical successor
operator. The policy separates operational/integrity replay, width dilution,
scale, nonlinear int8 denoising, quantizer precision, true residual capacity,
sensor null, binding, compounding, confidence, robustness and prospective pass.
Immutable failure memory closes only an exact scientific no-lift context;
operational failure remains replayable and a closed ladder advances to a novel
policy-extension requirement.

Native O1-O then routes one opaque token into one data-only fragment twice under
Python `-I -B -S`. Each child sees only a disposable byte-exact copy of eight
pinned core files, seven pinned runtime dependencies and a sanitized environment;
the original O1-O path is not disclosed. An inherited exclusive lifecycle lease,
35-second child timeout, exact AST marker, before/after tree audit and structural
work ledger prevent false recovery or fabricated zero-work claims. CPU/wall
accounting begins immediately after lease acquisition and therefore includes the
complete 384-artifact preflight plus both children. Thirty-two focused tests pass
(one optional environment-driven integration skips), two final semantic/adversarial
audits clear, and the real preflight remains pending without an O1C-0023
reservation. This is autonomous experiment composition infrastructure, not a new
cryptanalytic efficacy result.

`O1C-0022` is source-frozen at `ce56ba4` without starting or reserving a scientific
attempt. It is the first literal join from the corrected real full-round packet
reader to the exact addressed causal vault: each future frozen O1C-0019 fold emits
native `q_after-q_before` packet deltas, a label-free per-horizon median scale
quantizes them, and nested `K=12/52/128/256` public sensors feed the 352-byte O1C21
state while all 256 key bits remain unknown. Exact frozen work is 32 reader replays,
17,664 packet slots, 1,130,496 public work units and 7,391,232 nonnegative
calibration evaluations, with zero new pools, solver branches, entropy, sibling,
MPS or GPU calls. Post-freeze commit `2d8bf69` additionally proves the real
`.fap -> 330D Torch reader -> q-delta -> quantizer -> vault` ABI at K12 without
opening a label: base, exact repeat, actual polarity swap and a same-resource/
same-coordinate zeroed-330D ablation each bill 36 slots and 2,304 work units, or
9,216 total. The real and ablated q-deltas differ, proving payload sensitivity;
the primary state is exactly 352 bytes and actual polarity swap is antisymmetric
to `1e-6`. This is transport validation with an untrained reader, not efficacy.

The seven-arm control matrix separates raw/normalized float evidence, int8 vault
retention, last-horizon-only, unit-sign, coordinate-shuffled and zero-prior paths.
A pass requires every fold positive, at least +1 mean bit, strict K-growth, at
least 90% of positive normalized-float compression and positive margins over all
three mechanism controls. Real polarity-swapped K256 replay, duplicate invariance,
coordinate commutation and fold-local label exclusion override efficacy. The
literal O1-O path now compiles the exact CAUSAL MessagePack envelope through the
real local KnowledgeEngine/CodeAssembler and byte-replays a 64-byte table into an
independent 273-byte FSM without writing to O1-O. The focused surface is now 28
tests including the real-artifact ABI test; all ten native O1-O tests plus four
subtests pass when `O1O_FORGE_ROOT` is supplied. Thirty-four upstream regression
tests with 575 subtests and three final audits are green.

The cheap handcrafted alternative is closed rather than forgotten: four rank
regimes times eight manually summed feature families were negative at every
K/alpha setting. The least-negative K256 member reached 519/1,024 aggregate bits
but lost 213.404152 code bits. That preserves the learned 330D O1C-0019 reader as
the higher-ROI path and records a reproducible negative breadcrumb, not efficacy.

The latest sibling intake is also bounded rather than transplanted. A539's
training-frozen RACF-DES clause reader beat both declared controls on its first
12-target panel, but A541's fresh 12-target panel put all five learned readers
behind both controls and recovered zero of 108 executed top candidates. Across 24
prospective targets the unchanged A539 raw/centered anchors return to
`0.984864/0.991111` of the exact discrete-uniform geometric-rank expectation.
O1C-0022 therefore remains unchanged; only an all-float sensor null activates a
fallback using clause identity plus interaction-bearing pairs, proof antecedents
or exact contradictions. Exact hashes and the direct-versus-derived boundary are
recorded in
[`research/A539_A541_TRANSFER_20260718.md`](research/A539_A541_TRANSFER_20260718.md).

`O1C-0021` is implementation-frozen at `4ba1cc6` without consuming formal EVAL.
The full-width BUILD/CAL/DEV scratch path previously recovered 256/256 bits on
both broad DEV seeds in `134.522567` seconds on one CPU thread with a 352-byte O1
live state. That is synthetic causal accumulation, not ChaCha20 recovery. The
hardened source now gives the outcome-learned public FSM its own 273-byte state,
route, delayed marker, duplicate ledger and serialized commitments; bills exactly
`262,144 / 524,288 / 1,835,008` BUILD/CAL/EVAL FSM lookups; freezes a 64-byte table;
and enforces complement, duplicate, opaque-ID and coordinate equivariance. Three
independent read-only audits report no remaining P0/P1 blocker, with 31 focused
tests green. The broad recheck and sealed four-seed run remain deferred solely to
respect the active sibling compute/resource contract.

`O1C-0020` completed from clean execution commit `3aefaf7` and is classified
`EXACT_256_LEARNED_GATE_RETENTION`. A frozen O1 input gate, trained only on 32
BUILD seeds and calibrated on eight disjoint CAL seeds, routed one unified public
token stream into a packed 256-coordinate Bit-Vault. The deployment API received
no route label or oracle update mask. Four never-used EVALUATION seeds were each
tested at `H=0/65,536/1,048,576`: all 12 cells accepted exactly 256 bindings with
`TP=256`, `FP=0`, `FN=0` and recalled all 256 bits in randomized query order.

The complete live model state is exactly `352` bytes: `288` bytes of O1 fast state
plus a `64`-byte value/validity vault. It has zero external-index bytes, retained
model transcript bytes or stream-length-dependent model bytes; the 2,216 learned
slow parameters are persisted and billed separately. For each seed the complete
live-state digest is identical from zero to `2^20` distractors. A separate
`2^20`-token no-binding stream produces zero accepts and a byte-identical held
state, while a literal 4,096-token masked replay exactly matches sparse compaction.
The evaluator's `3,475,712` retained mask bytes are audit state, explicitly
separate from the model boundary and process peak.

The result is learning-dependent and storage-specific. Shuffled-label, untrained,
cue-rotated, cue-ablated and all-open controls all fail every longest-stream cell.
Matched 64-slot CountSketch and 64-channel holographic stores reach only
`68.1641%` and `77.6367%` mean accuracy and zero exact cells. The learned route has
zero CAL errors, a sampled margin of `+0.468235` and a global legal-token
certificate margin of `+0.454628`; the oracle ceiling is replayed only after the
prediction freeze. All 21 capsule members verify. A second invocation returns
`already-finalized-no-replay` without executing science.

The run consumed `9.55336` CPU seconds, `9.914966` elapsed seconds and
`438,747,136` peak RSS bytes on one CPU thread, with zero entropy, sibling,
solver, MPS or GPU calls. Manifest
`8380a3a1bbf826e62fbaa99f25e0ea1ba41f7020c101238b867ac99201077c59` and
scientific result
`6c12a0fcb9e0b58a86b8bea340ea475294b530372c9a9a28ddaa62724cab8cb5`
bind the capsule. This closes retention terminal (a), not cipher inversion: the
next discriminator is whether the same route/vault API can accumulate weak,
contradictory causal evidence rather than merely retain explicit bindings.

`O1C-0019` is implementation-frozen at `27cd5b1` but deliberately unexecuted while
the sibling W52 production run remains active. The committed artifact-only runner
imports exactly four immutable O1C-0018 BUILD pools (`8,336,169` source bytes;
corpus SHA `d137a931782b19e2cd8fdd44f38a9109d239ba332605c3a512078ca314c1be64`),
generates no solver work and materializes no held-out key during discovery. It
trains three reveal-delayed episodes per fold, refits the critic only against the
final frozen reader, then freezes all five policy trajectories and both exhaustive
reader trajectories before deriving the held-out label.

The deferred execution is now armed at operational commit `4511a06`. PID `67247`
is a detached, read-only watcher with an exec-inherited exclusive lock and a parent
ACK only after a real process/RAM/hash preflight. It sees all 24 current W52 shell,
A528 and A526 processes despite eight stale launcher PID files. O1C-0019 can exec
only after three identical terminal polls, no matching W52 process, at least 25%
free memory, load at most `0.75` per logical CPU, a clean descendant tree, and exact
config/runtime hashes. The later run starts its own PID-bound `caffeinate`; neither
the watcher nor the run writes to the sibling repository.

The three nested physical-work caps are `16,384/32,768/49,152`; the last is the
complete H64/H65/H96 packet field. Controls are true ACTION/STOP, the identical
true picker with STOP disabled, shifted-label stationary credit, fold-local static
packet reward, pool-blind uniform hash, and learned versus deterministic untrained
reader on the same exhaustive order. The STOP route is required to be an exact
prefix of its no-STOP twin. The current targeted regression is `29 passed` plus
`5` subtests for the science surface plus `17` interlock lifecycle tests; pycompile,
Ruff, real manifest/index discovery and the exact run-config loader pass. A
non-scientific one-fold/three-action real-artifact smoke traversed
both freeze callbacks and scoring with every structural gate green in `2.559` CPU s,
`2.803` wall s and `315,359,232` B peak RSS; its deliberately undertrained outcome
is not efficacy evidence. A subsequent two-process reproduction gives byte-identical
scientific result `79648ab86896b3ea5ee1b7acb74983057ff32b9901da18905a46ae073c8f36a8`,
learning freeze, prediction freeze and slot ledgers; volatile timing/RSS now affect
only a separate execution-report hash. No O1C-0019 efficacy number exists yet.

`O1C-0018` completed from clean execution commit `f40e71a`. It is the first full
256-bit, standard twenty-round ChaCha20 run of the continuous O1 reader and learned
picker: four reveal-delayed BUILD keys, then two disjoint DEVELOPMENT keys, all 256
bits unknown at probe time and only public counter/nonce/output passed to the
deterministic paired-proof sensor. Its frozen classification is
`NO_RAW_SIGNAL_PICKER_UNINTERPRETABLE`.

The exhaustive learned Bit-Vault is negative on both targets at
`-1.400387/-1.168901` bits (mean `-1.284644`). Training still improves the
untrained mean by `+0.724371` bits, but the coordinate-rotation control reaches
`+0.203963` mean and the direct final O1 field is `-0.093388`; raw transferable
orientation is therefore not established.

The early learned picker preserves a real breadcrumb. At W1, true reward is the
best arm on both targets at `+0.326847/+0.160175` bits. It beats the shifted-reward
critic in all six target-by-checkpoint cells, with positive IAUC margins on both
targets. Yet the score replay shows why this cannot be promoted: the first
decision has coverage contribution `0.5` versus learned reward about `0.00195`,
and only `0.169%` mean W1 score mass comes from learned reward. The hard
minimum-coverage gate and hash-32 shortlist make true/shifted and cross-target
routes nearly identical; forced later spending then destroys target-0 compression.

Post-reveal forensics also finds a training/deployment mismatch: a cumulative O1
query is repeatedly added as though it were incremental evidence. The direct
field avoids `1.191256` mean bits of the exhaustive path's damage. BUILD per-action
reward transfer is near zero (`0.013824` pairwise, `0.023765` leave-one-out), so
the critic is additionally trained on a nonstationary reader. These observations
define O1C-0019: packetize same-coordinate horizons, train an incremental/gated
readout, refit credits against the exact frozen reader, let every affordable
address be scored, replace compulsory breadth with soft no-starvation attention,
and learn HOLD/STOP/DECAY. Full forensics are in
[`research/O1C0018_POST_REVEAL_FORENSICS_20260717.md`](research/O1C0018_POST_REVEAL_FORENSICS_20260717.md).

The capsule verifies 51/51 members. Manifest
`fcbf43c99994c0debe5b39bb3e734ea1d1e23ba58e89b10ff2bb7e23886493fb`;
internal result
`db92bd86849ff93e0f9b935a72f64f1b4bd46b134747c913ee82e5d772ac11c9`.

`O1C-0017` completed from clean freeze commit `22ea4dd` and is independently
verified `MECHANISM_PASS`. After eight reveal-delayed BUILD episodes, the unchanged
reader attacked 16 disjoint full-256 synthetic episodes and obtained `3286/4096`
bits (`80.224609%`), mean NLL `213.691258` and mean compression
`+42.308742` bits. Every target is positive; the weakest target still has 195/256
correct bits. All predictions were persisted before label scoring.

The controls isolate the mechanism. Hidden-channel ablation gives `-4.392651`
bits, shifted-label learning `-0.456155`, the untrained reader `-7.336737`, and the
same learned reader's raw end-of-stream O1 field `-4.922579`. Primary margins are
therefore `+46.701393`, `+42.764897`, and `+47.231321` bits respectively. Exact
polarity-swap antisymmetry, common-only zero orientation, complete coordinate
coverage and fixed fast-state bytes all pass. Capsule manifest
`59f1f59b4e24545391cb06cd2bee395285d4385c893af36d18def28bcb3858fd`
verifies 18/18 members; internal result
`609014695bc3013bb971d7d05b682d18797af5c9d9cd31561cdc41de120ff28c`.

This is the wanted autonomous-learning proof at the architecture level: the model
was not told which of 330 channels carried orientation, learned only after prior
episodes were frozen, and retained the useful addressed readings where the raw
holographic end field lost them to crosstalk. It is deliberately not evidence that
ChaCha20 exposes such a channel, not a stateless-baseline comparison, not proof
that O1 memory is necessary, and not a learned-picker result. O1C-0018 has now
tested that transition and localizes the next limits to reader accumulation,
critic stationarity and picker agency.

`O1C-0016` is complete and independently verified. The frozen equal-logit h96+h65
ensemble obtains `4093/8192` bits and `-0.078249097` bit/key compression on 32
entirely new full-256 targets. Exact h96 obtains `-0.175000`, h65 `-0.033913`, and
the matched shuffled ensemble `+0.001976` bit/key. Only 11/32 targets are positive;
the primary loses to shuffled by `-0.080225` bit/key (`z=-0.555358`). The ensemble
improves h96 but loses to h65, and its promotion z is only `1.004470`. The frozen
classifications are therefore `NOT_REPLICATED` and `DO_NOT_PROMOTE`; exact keys are
zero.

The result is null-like at useful resolutions: byte top-1/top-4/top-16 counts are
`4/16/61` against uniform expectations `4/16/64`, zero 16-bit groups are top-16,
and the best million-decoy rank 45,147 is unexceptional across 32 tries. Six
coordinates reach 22/32 correct against 6.41 expected; the best 24/32 coordinate
has familywise null probability about 0.592. O1C-0014-to-0016 coordinate transfer
is approximately zero.

The O1C-0016 common-mode diagnosis still determines the real-cipher transition:
per-target h65 primary and matched-shuffled compression correlate `0.999905`.
O1C-0017 shows that the replacement machinery can autonomously discover a hidden
orientation and retain it. O1C-0018 finds a positive early true-versus-shifted
picker margin but no raw full-round gate pass; O1C-0019 must give that learned
utility actual control over target-conditioned packet selection and stopping.

The O1C-0016 capsule verifies 680/680 members. All commitments open and every
output independently recomputes. It used `1972.624545` billed CPU seconds,
`1620.537008` wall seconds, `17,920` native branches, `414.8125` MiB conservative
peak RSS, `67,584` bytes of live target state and `6,768,561` persistent bytes.
Manifest:
`fd0469885ee436414f94d708006cc40d86fc730d25b618167c7d664b3fe195ea`;
internal result:
`6146dbfe10e1add60fe5d16f133c5b1acdced42bcf2249561926d26ee0e11652`.
Detailed forensics are in
[`research/O1C0016_POST_REVEAL_FORENSICS_20260717.md`](research/O1C0016_POST_REVEAL_FORENSICS_20260717.md).

`O1C-0015` remains an immutable operational resource failure, not a scientific
inverse result. It froze all 32 factual predictions and three controls, then
revealed all 32 targets once in process memory before the old late resource gate
fired. No reveal receipt, evaluation or final scientific report was persisted, so
no key metric may be reconstructed or claimed. All 32 targets are burned and may
never be replayed.

The failed capsule
`runs/20260717_103252_O1C-0015_full256-polyphase-blind-replication-v1/`
verifies `579/579`; manifest
`326bc30a1499f6479d306df43b17ec390c020832bb5d1816fa8ab9f7f9660314`
and prediction-set commitment
`f2958da162a2dca74f2c5dd62ccb45f3d764be7c8f71200ee3afba8409a62116`
are immutable. The run exceeded all three old soft ceilings: CPU `>1600 s`, peak
RSS `>384 MiB`, and wall `>1400 s`; the exact values were discarded by the old
exception path and are unavailable.

`O1C-0014` reloaded O1C-0013's exact primary reader
`796e79ec932b990a59ecbc34216c4878b9279bae3bb136fe0832e580bcb2e9f8`
and shuffled reader without fitting, reselection, sign, temperature or scale
changes. The protocol and reader bytes were persisted before exactly eight fresh
OS-random key calls; all eight factual predictions and three controls were
persisted before any reveal. Every target was standard twenty-round ChaCha20 with
all 256 key bits unknown and only public counter, nonce and output at inference.

The primary reader obtained `1053/2048` bits and NLL `255.766215857` bit/key,
equivalent to `+0.233784143` bit/key compression. The exact conditional-uniform
reference gives `z=1.819365` (`p≈0.034428`), every leave-one-target-out mean remains
positive, and the primary beats the shuffled reader by `+1.524765187` bit/key.
However only `4/8` targets are individually positive, the paired reader-control
comparison is only `z=0.838026`, and wrong-nonce/byte-rotate controls are positive.
The predeclared classification is therefore `NOT_REPLICATED`, not a stable signal
or SOTA result. There are zero exact keys; the best million-decoy rank is `10,875`.

Post-reveal mechanism diagnostics do not alter that verdict. All three already-
existing unary horizons are aggregate-positive (`h64 +0.139097`, `h96 +0.233784`,
`h65 +0.188340` bit/key), while the richer ARX24 and ARX24+Motif12 arms are
negative (`-0.374410` and `-0.355199`). This localizes the current breadcrumb to
  paired proof difficulty across wavelengths and rejects the present coarse ARX/
  motif aggregation as the next blind primary. A fixed h96+h65 equal-logit
  ensemble gives an exploratory `+0.229` bit/key, `1066/2048` bits, `6/8` positive
  targets and conditional `z=2.107`; O1C-0015 must test it only on fresh targets.

The O1C-0014 capsule verifies 124/124 members. It used `306.194798` billed CPU
seconds, `245.756482` wall seconds, `5,632` native branches, `302.578125` MiB peak
RSS and `2,947,408` persistent bytes. Sibling reads/writes, MPS and GPU calls are
zero. Capsule manifest:
`741718cbc6b63de24f4d9c89cd2aedc8e9779a0ebb38adc4d40666e97ce24bcf`;
internal result:
`ecc06b011a95f6ceeec08641b68e1105511cf714cc250f9fe3b62e66c2af4c4a`.

`O1C-0013` was the first complete learned full-256 causal-reader experiment. Four
deterministic BUILD keys and two disjoint CAL keys each generated the unchanged
O1C-0012 paired public-CNF field.  Labels were unavailable until each public state
was frozen.  BUILD fitted only shared signed orientation; CAL selected one of the
predeclared wavelengths and scale choices.  The selected `horizon_1` reader
(`h96`, ridge `0.001`, temperature `0.5`, logit scale `1.0`) was serialized and
reloaded before exactly two OS-random target entropy calls.

On those two fresh sealed standard-ChaCha20 targets the frozen reader obtains
`259/512` bits and mean NLL `255.911078` bits, or `+0.0889215` bit of effective
compression per key.  Its frozen shuffled-key counterpart obtains `239/512` and
`-3.217332` bit/key, a primary margin of `+3.306254` bit/key.  The two individual
compressions are `-0.186702` and `+0.364545` bit, so the aggregate is not yet a
stable effect.  Full-key million-decoy ranks are `580,519` and `194,708`; exact
keys recovered are zero.  Across 64 factorized bytes the best truth rank is `2`
and five are top-16; no byte or 16-bit block is exactly mode-correct.

All three preregistered target controls are directionally negative against the
anchor key: output-bit flip `-0.272987`, wrong nonce `-0.167376`, and output-byte
rotation `-0.040618` bit.  Every lifecycle, public-recompute, swap, containment,
memory and work gate passes.  Live target state is exactly `58,368` bytes
(`17,408` causal state + `39,936` bounded feature bank + `1,024` logits), with no
candidate keys or transcripts.  The static primary reader is `281,764` bytes.

The capsule verifies 63/63 members.  It used `392.187980` billed CPU seconds,
`314.384032` wall seconds, `5,632` billed native branches and a conservative
process-group peak of `321.90625` MiB; persistent artifacts are `2,479,016` bytes.
Sibling reads/writes, MPS and GPU calls are zero.  Capsule manifest:
`a0d4df5c01f7de3c65a429f9589e46d784f802bc1f8e0aa90dffb011be46922c`;
internal result:
`a70610d3d589e97048c6045747c0821e5669c5dc89e420df79b0fca43476d4cd`.

`O1C-0011` compiled the complete standard twenty-round ChaCha20 block relation
directly at full key width.  Variables `1..256` are the unknown key, `257..384`
the public counter/nonce and `385..896` the public 512-bit output; internal wires
begin at `897`.  The immutable template contains `32,128` variables, `187,370`
clauses and `656` semantically named add/XOR operators.  Every operator carries
32 exact LSB-first bit ranges with explicit sum, carry or XOR variables and
one-based inclusive clause ancestry.

The public attacker instance adds exactly `640` counter/nonce/output units and
zero key units (`188,010` clauses).  Two persisted bit-173 probes share the exact
public relation and differ only in the final opposite key literal.  Byte-identical
double compilation passed; the RFC fixed-key instance is SAT, its one-bit output
flip is UNSAT, and an independent second 256-bit vector is SAT.  This validates
the inversion substrate and causal address map; it does not yet claim an unknown-
key solve or inverse signal.

The capsule verifies 18/18 members.  CPU work was `8.692029` s, peak through
artifact persistence `163.59375` MiB, maximum temporary workspace `25,414,624`
bytes and persistent CNF artifacts `21,069,379` bytes.  Sibling reads/writes,
MPS/GPU calls and fresh random targets were all zero.  Capsule manifest:
`b7a07e6461805946897adbfb90da9e9f55ff1074e9aa1343f602eecb0645b7b4`;
internal result:
`6c4fd7becd5307d60b30e16ea1fae8d3f4739b06c888204d638950c94b53adfe`.

`O1C-0010` prospectively copied the exact O1C-0009 direct and shuffled model bytes,
froze the post-reveal signed scales and every gate before target entropy, then
attacked 2,048 new broker-secret uniform keys with all 256 bits unknown.  The six
`2048 x 256` posterior/control matrices (`25,165,824` bytes) were persisted before
the first reveal.  Direct mean NLL was `256.0190884625`, i.e. compression
`-0.0190884625` bit, conditional reference `z=-0.94608`, and target-level 3-SE
lower bound `-0.032620` bit.  It lost to the signed shuffled control by
`0.0175411` bit and beat output permutation by only `0.0009622` bit (`z=0.1902`).
Only the algebraic reverse-polarity checksum passed; every efficacy criterion
failed.  The O1C-0009 `+0.023159`-bit observation was finite-panel selection noise,
not a transferable orientation.

The O1C-0010 capsule verifies 23/23 members.  All 2,048 commitments open, all keys
recompute their standard twenty-round outputs and every receipt binds prediction
blob `4643e0e849178014ede98e355037829158ca2eadc9b404671a8f64d6904e2dee`.
CPU work was `2.424391` s; peak through outcome persistence `201.96875` MiB and
end-to-end process peak `245.390625` MiB, with zero sibling, MPS or GPU work.
Capsule manifest:
`a87b7a9fb799d667e9d2e670f759ca4f389aac2be9cb932c3f308ab669f4ab7c`.

`O1C-0009` attacked 128 broker-secret uniform keys with all 256 bits unknown.  The
four frozen readers and every factual/control posterior were persisted before the
one-shot reveal.  Calibration selected scale zero for direct, relative, distilled
and shuffled-key arms, so all declared DEV posteriors remained exactly uniform:
mean NLL `256.0`, effective compression `0.0`, zero familywise transferable bits.
This closes the first linear full-round end-output reader, not the moonshot.

The immutable capsule verifies 25/25 members.  Its 128 publications are unique,
all 128 revealed keys exactly reproduce their public ChaCha20 outputs, and every
reveal receipt binds prediction blob
`8431b3c19a697ce0d48e66d29b199ec6d199670870d40231564c9516e3c34ad2`.
Peak RSS was `182.90625` MiB, CPU work `6.923216` s, with zero sibling, MPS or GPU
work.  Capsule manifest:
`f31d7672921dc0c2ec684cf8c5247a3ff2386fbea316c2eab98072cd22fb29d2`.

One post-reveal diagnostic was retained rather than discarded: allowing a signed
global scale chosen from CAL only gives the frozen direct reader scale
`-0.03860970720667151`, CAL NLL `255.984754` and O1C-0009 DEV NLL `255.976841`
(`+0.023159` bit).  This was not preregistered and is not a result claim.  Its
target-level standard deviation is `0.199937` bit. O1C-0010 has now closed it on a
16-times larger prospective panel. The sealed broker remains public-view-only in
memory and retains no privileged round traces.

The 2026-07-17 read-only W52 intake supplied mechanism, not target data.  A447/A448
show that exact proof ancestry transfers where flattened clause provenance does
not.  A460/A462/A463 expose complementary switching wavelengths `64/96/65`; A465
combines them with a cubic Product-of-Experts; A469 shows that interaction evidence
must be positive, bucket-local and identity-preserving.  These become the sensor,
timescale, backbone and correction layers of the Living Inverse.

The immutable foundation contains four build and two development targets, 72
deployment contrasts across six proposal families, 2,576 attacker-valid features
per one-block contrast, exact RFC-compatible round/carry traces, one-bit output and
wrong-nonce controls, a million-decoy rank path and a sealed full-256 broker.  The
random posterior measures exactly `256.0` bits; the metric oracle reaches `3.71189`
bits, exact mode, rank one and the exact verification beam.  No target trace field,
fresh target, sibling read/write, MPS or GPU call occurred.  Capsule manifest:
`50cd1dcd83034d69aafd2e7890d62b9f2c25b6e65c5a929d3119027a71105449`.

O1C-0007 remains a useful boundary: a pure unary state is structurally compact but
its selected result has exact conditional `p=0.593505859375`.  The new architecture
therefore includes pair/causal interaction from its first trained arm rather than
repeating the unary decoder on another narrow target.

The full design and exact attacker boundary are in
[`docs/O1_256_LIVING_INVERSE.md`](docs/O1_256_LIVING_INVERSE.md); the measured W52
transfer map is in
[`research/W52_TRANSFER_20260717.md`](research/W52_TRANSFER_20260717.md), and the
latest result audit is in
[`research/O1C0016_POST_REVEAL_FORENSICS_20260717.md`](research/O1C0016_POST_REVEAL_FORENSICS_20260717.md).
The implemented continuous fast/slow learner, its frozen controls and the
O1C-0017 result boundary are documented in
[`docs/O1_ONLINE_MOBIUS_CONTROLLER.md`](docs/O1_ONLINE_MOBIUS_CONTROLLER.md).

## Active process table

| Attempt | PID | Started | Command | Progress | ETA |
|---|---:|---|---|---|---|
| Main scientific run | — | 2026-07-19 09:19 | O1C-0061 exact joint-score baseline | terminal: active pre-model bound drop, zero trail prunes, no recovery | complete |
| Matched augmentation | — | 2026-07-19 09:55 | APPLE-VIEW-0008 Cross-Block CNF | terminal: six safe trail prunes and strict matched effect, no recovery | complete |
| 4K resource promotion | — | 2026-07-19 11:45 | O1C-0064 instrumented Full-256 sieve | terminal: guarded memory stop at 1,040,285,696 B after 29.805 s; no science result | complete |
| Parallel bound build | — | 2026-07-19 11:23 | APPLE-VIEW-0009 exact width-6 grouping | terminal: strictly tighter and 799,232 B smaller than frozen pairs; current-native RSS benefit must come indirectly from pruning | complete |
| Matched grouped native | — | 2026-07-19 12:36 | O1C-0065 exact width-6 Full-256 sieve | terminal: tighter bounds/smaller logical cache, but 6→6 cuts and identical decisions/propagations; no recovery | complete |
| Episodic vault | — | 2026-07-19 13:58 | O1C-0066 APPLE8 score-threshold no-good vault | terminal: two completed episodes grow 0→6→12 clauses and change bounded search; episode 2 stops in adapter validation, no truth/key/retry | complete |
| Sealed-vault continuation | — | 2026-07-19 15:26 | O1C-0067 APPLE8 one-call continuation | terminal: one vault-index-7 (zero-based; eighth-clause) duplicate, vault unchanged at 12 clauses; lower decisions/propagations, no novelty/truth/key | complete |
| Complementary phase reader | — | 2026-07-19 16:18 | O1C-0068 APPLE8 one-call phase-0 reader | terminal: 190 novel plus five duplicate exact exclusions grow vault 12→202 clauses; no model/key/truth/UNSAT | complete |
| Alternating phase-1 reader | — | 2026-07-19 17:08 | O1C-0069 APPLE8 one-call composition | terminal: one zero-based vault-index-7/eighth-clause input duplicate, 0 novel; vault unchanged at 202 clauses and native trace exactly equals O1C-0067; no model/key/truth/UNSAT | complete |
| Vault-conditioned phase reader | — | 2026-07-19 18:10 | O1C-0070 one-call cut-majority polarity reader | terminal: active distinct trace and higher minimum UB, but 0 emitted/novel clauses, unchanged 202-clause vault and no model/key/truth | complete |
| Vault-ranked decision reader | — | 2026-07-19 19:27 | O1C-0071 one-call confidence-ranked `cb_decide` reader | terminal: strong order control and 66.78% fewer decisions, but exact seven-rank redecision cascade drives 91,260,183 propagations; 0 clauses/model/key | complete |
| Vault backtrack-release reader | — | 2026-07-19 20:44 | O1C-0072 one-call monotone consume-once reader | terminal: 255 once-returns / 255 guided releases / 0 redecisions; propagations fall 15.8354x to 5,763,035, but 0 clauses/model/key | complete |
| Vault release-contrast reader | — | 2026-07-19 21:56 | O1C-0073 one-call original-then-opposite reader | terminal: all 255 pairs complete and 311 novel exact exclusions discovered; fail-closed at 513 total clauses against the 512-clause archive cap, no next vault/model/key | complete |
| Causal-attic stream | — | 2026-07-19 23:18 | O1C-0074 four-episode complete-attic/K256 stream | terminal: six recurring inactive clauses alter attention, the next episode adds 37 globally novel exclusions, then two bit-identical fixed-point episodes; complete attic 513→550 while live state remains 256 | complete |
| Causal-residency stream | — | 2026-07-20 00:27 | O1C-0075 two-page nonrepeating K256 stream | terminal: all 545 undominated clauses receive residency with zero debt, but both byte-distinct pages exactly reproduce the O1C-0074 fixed point and emit nothing | complete |
| Causal-frontier reader | — | 2026-07-20 01:36 | O1C-0076 one-call 29-row parent-zero frontier | terminal: first parent zero arrives after all rows are assigned; 18 falsifying / 11 rescue skips, zero substitutions, unchanged trace and no science gain | complete |
| Residual-polarity staging | — | 2026-07-20 02:55 | O1C-0077 one-call two-row upstream polarity overlay | terminal: four staged returns activate and change trace; decisions -61.36%, minimum UB moves closer to threshold, but zero prune/emission/model | complete |
| Rescue-prefix preemption | — | 2026-07-20 06:55 | O1C-0078 one-call 11-row prefix before inherited reader | operational terminal: all prefix rows consumed and parent reached, then the returned-ever/opposite-sign invariant throws before stdout/native result; no science classification | complete |
| Central decision ownership | — | 2026-07-20 08:57 | O1C-0079 one-call typed decision-instance arbiter plus unchanged prefix | corrected terminal: 549 proposals/bindings/releases, two unobserved tokens safely followed by foreign opposite-sign assignments; all 11 prefix rows consumed, 9 bound/released, 0 rescue skips; operational and qualified-prefix activation true, 0 science gain | complete |
| Exact one-bit child bounds | — | 2026-07-20 12:46 | O1C-0080 one-call same-parent `U0/U1` reader on fresh Page 7 | terminal: 285,725 probes / 571,450 child bounds, all `NEITHER_PRUNABLE`; minimum `18.464862193097684`, margin `+3.8586833952047215`; exact probe operation true, crossing/science false | complete |
| Centered bound-differential stream | — | 2026-07-20 13:02 | O1C-0081 target-free offline census over the sealed 16,384-event prefix | mechanism hit: raw 95.2209% polarity collapses to balanced centered signs; persistent var185 priority 91.7528 vs permuted max 3.0907; temporal correlation 0.8538; 28,672 B O(256), no bit/key/science claim | complete |
| Live centered proof-mining reader | — | 2026-07-20 14:30 | O1C-0082 one-call online parent-centered reader on fresh Page 8 | terminal science gain: 255 confirmed one-shot actions, 33,106 probes, 257 safe threshold prunes and 257 globally novel clauses after 9 conflicts; capacity stop at 513 combined clauses, no model/key/entropy claim | complete |
| Causal-attic capacity rollover | — | 2026-07-20 15:31 | O1C-0083 zero-call ingestion plus fresh Page-9 preparation | prepared: 257 new unique occurrences; attic 13 chunks / 807 unique / 815 occurrences / 9 relations / 801 undominated; sealed `next_active_limit=255` Page 9 has 255 clauses / 721,187 literals / 2,885,959 B, categories 4 roots + 43 pinned + 208 new debt, SHA `8c3b8cc3…` and 257-clause headroom; Page 9 unburned at preparation, later burned by O1C-0084 | complete |
| Page-9 live-bank continuation | — | 2026-07-20 16:26 | O1C-0084 one sealed Page-9 / lineage-22 intent and process call | operational terminal before native `main`: `-Wl,-no_uuid` removed Darwin-required `LC_UUID`, so `dyld` returned no native result; actual/billed conflicts null, no solver construction/science/state update; Page 9 burned, attic/bank unchanged | complete |
| Page-10 live-bank continuation | — | 2026-07-20 17:04 | O1C-0085 one sealed Page-10 / lineage-23 call after build-once exact-byte help smoke | terminal science gain: exact `128/128/128`; 255 confirmed failure-first actions / 32,840 probes; base sieve fully emits 23 safe trail-UB clauses / 67,130 literals, all globally novel against the 807-clause attic. `actual_certified_prunes=0` is the separate action-crossing count; no key/model/closure/entropy-domain gain. Next vault available, bank evolves to `2c0c4ccb…`; Page 10 burned | complete |
| Page-11 live-bank continuation | — | 2026-07-20 18:12 | O1C-0086 one sealed Page-11 / lineage-24 call after zero-call rollover | terminal science gain: `128/131/131`; 255 failure-first actions / 100,038 probes; base sieve fully emits 202 safe trail-UB clauses / 546,864 literals, all globally novel against the 830-clause attic by independent zero-intersection hash audit. `actual_certified_prunes=0` remains the separate action-crossing count; no key/model/closure/entropy-domain gain. Next vault available, bank evolves to `658fd285…`; Page 11 burned | complete |
| Page-12 causal rollover | — | 2026-07-20 18:39 | O1C-0087 zero-call ingestion plus fresh Page-12 / lineage-25 preparation | prepared: all 202 new clauses resident; attic 15 chunks / 1,032 unique / 1,040 occurrences / 10 relations / 1,025 undominated; Page 12 has 254 clauses / 681,054 literals / 2,725,423 B, categories 5 roots + 43 pinned + 202 new debt + 4 recycled, SHA `44205f81…`, headroom 258 clauses / 918,946 literals / 5,663,185 B; bank/receipt exact; Page 12 unburned | complete |
| Page-12 live-bank continuation | — | 2026-07-20 19:01 | O1C-0088 one sealed Page-12 / lineage-25 call after zero-call rollover | terminal science gain: `128/55/55`; 255 failure-first actions / 33,413 probes; base sieve emits 259 safe trail-UB clauses / 744,973 literals, all globally novel against the 1,032-clause attic. Capacity-censored at `254+259=513`; bank evolves to `0203de9f…`; no key/model/closure/entropy-domain gain; Page 12 burned | complete |
| Page-13 causal rollover | — | 2026-07-20 19:27 | O1C-0089 zero-call ingestion plus fresh Page-13 / lineage-26 preparation | prepared: attic 16 chunks / 1,291 unique / 1,299 occurrences / 10 relations / 1,284 undominated; Page 13 has 253 clauses / 711,355 literals / 2,846,623 B, categories 5 roots + 43 pinned + 205 new debt, SHA `4c1b7d5a…`, exactly 259-clause headroom. All new clauses retained; 205 resident / 54 explicit nonresidents; bank/receipt exact; Page 13 unburned | complete |
| Page-13 live-bank continuation | — | 2026-07-20 19:57 | O1C-0090 one sealed Page-13 / lineage-26 call after zero-call rollover | terminal science gain: `128/46/46`; 255 failure-first actions / 33,890 probes; base sieve emits 260 safe trail-UB clauses / 743,794 literals, all globally novel against the 1,291-clause attic. Capacity-censored at `253+260=513`; bank evolves to `715bfbc2…`; no key/model/closure/entropy-domain gain; Page 13 burned | complete |
| Page-14 causal rollover | — | 2026-07-20 20:34 | O1C-0091 zero-call ingestion plus fresh Page-14 / lineage-27 preparation | prepared: attic 17 chunks / 1,551 unique / 1,559 occurrences / 13 relations / 1,541 undominated; Page 14 has 252 clauses / 704,145 literals / 2,817,779 B, categories 8 roots + 43 pinned + 201 new debt, SHA `00a5a4a7…`, exactly 260-clause headroom. All new clauses retained; 190 resident / 70 explicit nonresidents, including 3 dominated; bank/receipt exact; Page 14 unburned | complete |
| Page-14 live-bank continuation | — | 2026-07-20 20:58 | O1C-0092 one sealed Page-14 / lineage-27 call after zero-call rollover | terminal science gain: `128/10/10`; 255 failure-first actions / 33,398 probes; base sieve emits 261 safe trail-UB clauses / 756,414 literals, all globally novel against the 1,551-clause attic. Capacity-censored at `252+261=513`; bank evolves to `97a325c9…`; no key/model/closure/entropy-domain gain; Page 14 burned | complete |
| Page-15 causal rollover | — | 2026-07-20 21:38 | O1C-0093 zero-call ingestion plus fresh Page-15 / lineage-28 preparation | prepared: attic 18 chunks / 1,812 unique / 1,820 occurrences / 14 relations / 1,801 undominated; Page 15 has 251 clauses / 710,463 literals / 2,843,047 B, categories 9 roots + 43 pinned + 199 new debt, SHA `71f4b544…`, exactly 261-clause headroom. All new clauses retained; 160 resident / 101 explicit nonresidents, one dominated; bank/receipt exact; Page 15 was unburned at preparation and is later burned by O1C-0095 | complete |
| Page-14 nine-axis quotient | — | 2026-07-20 21:40 | O1C-0094 zero-call lossless factorization and streaming reconstruction | all 261 clause/witness identities and aggregate round-trip exactly; 2,709 shared core + five prefix residuals + 2,780 tail core + 118-variable nine-axis map + 256 codewords. Conservative literal entries `756,414→47,514` (`15.9198x`); packed retained state 18,034 B, max decoder 29,766 B; compression-only, no key/logic claim | complete |
| Page-15 live-bank continuation | — | 2026-07-20 22:01 | O1C-0095 one sealed Page-15 / lineage-28 call through native v26 and adapter v29 | operational terminal after native completion: code-0 JSON returned, then adapter rejected `priority_seed` because two receipt-provenance fields were absent from `_SEED_FIELDS`; stdout/result not persisted, actual/billed conflicts null, no science result. Page 15 burned; attic/bank unchanged; never retry | complete |
| Page-16 transport recovery | — | 2026-07-20 22:35 | O1C-0096 zero-call fresh Page-16 / lineage-29 projection from unchanged certified state | prepared: Page 16 has 251 clauses / 707,566 literals / 2,831,459 B, categories 9 roots + 43 pinned + 167 debt + 32 recycled, SHA `fb3b5669…`, with 261 clause / 892,434 literal / 5,557,149 B headroom. All 167 prior debt clauses admitted, remaining debt zero; attic/bank/receipt unchanged; Page 16 was unburned at preparation and is later burned by O1C-0097 | complete |
| Page-16 live-bank continuation | — | 2026-07-20 22:47 | O1C-0097 one repaired-contract Page-16 / lineage-29 call | terminal science gain: exact `128/21/21`; 533 decisions / 2,835,645 propagations; 255 failure-first actions / 33,243 probes / zero certified crossings. The 263 occurrences contain 262 unique globally novel clauses; sole duplicate indices 6/7 share 2,859 literals, UB `13.293490727958314`, SHA `d479f133…`. All witnesses are strict below tau; bank evolves to `8100bccf…`; Page 16 burned | complete |
| Page-17 causal rollover | — | 2026-07-20 23:38 | O1C-0098 zero-call ingestion plus fresh Page-17 / lineage-30 preparation | prepared: all 263 occurrences become one 262-clause / 745,152-literal chunk; attic 19 chunks / 2,074 unique / 2,083 occurrences / 9 duplicates / 14 relations / 2,063 undominated. Page 17 has 249 clauses / 693,183 literals / 2,773,919 B, categories 9 roots + 43 pinned + 197 new debt, SHA `0c25ce47…`, with exact 263-clause headroom. Bank/receipt exact; Page 17 unburned | complete |
| Page-17 live-bank continuation | — | 2026-07-21 00:40 | O1C-0099 one sealed Page-17 / lineage-30 call | operational terminal: one native call exits 1 after 19.822776 s with empty stdout and `decision ownership event cap exceeded`; requested conflicts 128, actual/billed null, no native result/science/state update. Fixed 65,536-row ownership telemetry is dominated by non-claiming foreign assignments; Page 17 burned, never replay | complete |
| Page-18 telemetry recovery | — | 2026-07-21 01:28 | O1C-0100 zero-call reprojection from unchanged certified O1C-0098 state | prepared: exact 19-chunk / 2,074-clause attic and `8100bccf…` bank retained; fresh Page 18 / lineage 31 has 249 clauses / 669,910 literals / 2,680,827 B, SHA `5d89bbe0…`, composition `9+43+65+132`, all 65 prior debt admitted, zero residual debt and 263-clause headroom. Only O1C-0099's failure receipt enters as provenance; no partial science/state imported; Page 18 unburned | complete |
| Page-18 bounded live-bank continuation | — | 2026-07-21 01:45 | O1C-0101 one sealed Page-18 / lineage-31 call through bounded ownership v3 | terminal science gain: exact `128/36/36`; 551 decisions / 2,673,681 propagations; 255 confirmed actions / 33,222 probes / zero certified crossings. Base sieve emits 264 distinct globally novel clauses / 766,686 literals, all strict below tau; bank evolves to `a8e137b1…`. 72,656 ownership events complete with only 774 lifecycle rows retained and 71,882 nonclaims compacted. No key/model/entropy-domain gain; Page 18 burned | complete |
| Page-19 certified-resolution rollover | — | 2026-07-21 03:11 | O1C-0102 zero-call emitted-attic ingestion plus separate derived closure and composed Page-19 preparation | prepared: emitted attic 20 chunks / 2,338 unique / 2,347 occurrences; five certified derived identities remain a separate non-occurrence namespace. Fresh Page 19 / lineage 32 has 245 emitted + 3 derived residents, 248 clauses / 702,343 literals / 2,810,555 B, SHA `3857519d…`, and 264-clause headroom. Global-known baseline is 2,343; exact 13-file / 7,461,805 B bundle; no solver/science call and Page 19 unburned | complete |
| Page-19 closure-guided continuation | — | 2026-07-21 03:39 | O1C-0103 one sealed Page-19 / lineage-32 call through the two-namespace known registry | terminal science gain: exact `128/18/18`; 536 decisions / 2,309,137 propagations; 255 confirmed actions / 33,180 probes / zero certified crossings. Base sieve emits 266 occurrences / 265 unique globally novel clauses / 755,792 unique literals; one current-stream duplicate and zero prior-registry collisions. Bank evolves to `c0db45c1…`; bounded ownership retains 774 lifecycle rows and compacts 24,509 nonclaims. Zero-call resolution reaches an 84-clause fixed point / 52-clause antichain. No key/model/entropy-domain gain; Page 19 burned | complete |
| Page-20 closure-composed rollover | — | 2026-07-21 05:34 | O1C-0104 zero-call native-attic ingestion plus two separate derived proof namespaces and composed Page-20 preparation | prepared: native attic 2,603 unique / 2,613 occurrences; append-only logical registry 2,692 / 119 relations / 2,579 undominated. The then-fresh Page 20 / lineage 33 is 192 native + 3 inherited-derived + 52 new-derived = 247 clauses / 690,319 literals / 2,762,455 B, SHA `537f63c5…`, with exact 265-clause headroom. Canonical 16-file / 9,605,074 B bundle, manifest `2e784eea…`; zero calls. O1C-0105 later burned Page 20 permanently | complete |
| Page-20 clause-type boundary | — | 2026-07-21 06:10 | O1C-0105 sole sealed Page-20 / lineage-33 continuation attempt | operational terminal before native command construction: the flat grouped-bound certifier accepts 192/192 emitted, 3/3 inherited-derived and 41/52 new-derived clauses, then rejects the first of eleven resolution-valid but standalone-bound-uncertifiable clauses. One call / 128 requested are consumed; actual/billed null, command/stdout/RSS absent, science gain false. Page 20 burned; exact O1C-0103 state and all proof sidecars remain intact | complete |
| Page-21 type-safe rollover | — | 2026-07-21 07:51 | O1C-0106 zero-call three-namespace projection and atomic Page-21 / lineage-34 publication | prepared: fresh unburned Page 21 is 203 emitted + 3 inherited-derived + 41 new-derived = 247 clauses / 690,330 literals / 2,762,499 B, SHA `36091952…`; real v8/native-equivalent certification passes 247/247 with maximum UB `14.605986705470585 < tau` and 265-clause headroom. All eleven ACTIVE exclusions remain byte-exact in logical sidecars; registry stays 2,692. Canonical 17-file bundle manifest `91044c23…`; zero calls/reads/reveals/refits | complete |
| O1C-0155 resident proof loop | native `74006` | 2026-07-22 | continual receipt-before-command exact search | natural terminal at 489 queries: final width244, `0/1/488` SAT/UNSAT/UNKNOWN, zero accepted shrinks; PID gone | complete |
| O1C-0168 matched memory-off control | native `94781` | 2026-07-23 04:19 | one fresh exact M240 r0 replay | exact scientific match to archived r0/status0, ACK/STOP/footer complete, PID reaped; narrow frozen-identity causal bridge PROVEN | complete |
| O1C-0167 resident M238 | O1C-0231 natural terminal evidence frozen | 2026-07-23 23:32 | repeated exact `{200,18}` M238 query from injected proven M240 | naturally completed 512×status0 with exact command/receipt/ACK/checkpoint/result parity PASS, final width240/generation0, no status10/status20/core/model/key/bit/recovery and graceful `attempt_limit_512_status0`. Final score history 21 GREEN / 2 `STRUCTURAL_GREEN_COST_CONTENDED` / 41 NOT_GREEN; retained K maximum r456..463 `2.1388214351741381`. Controller49928/native50123 reaped, lock absent, stderr empty, sealed mode0444. Local `UNKNOWN-AT-NATURAL-BUDGET`; never restart | complete |
| O1C-0213 assumption-crossover arm | O1C-0235 terminal evidence frozen | 2026-07-23 20:34 | isolated natural-prefix control followed by actual r192 selector crossover | naturally completed 512×status0 with exact command/receipt/ACK/checkpoint/result parity; no Core/model/key/bit/recovery. O1C-0232's predeclared r192..199 causal result remains proven, while the full r192..511 treatment closes at decisions `+2.26556%` and propagations `+4.98417%` versus control. Controller15998/native16108 exited naturally; never restart | complete |
| O1C-0166 resident M238 | terminal evidence frozen | 2026-07-23 12:32 | repeated exact `{25,235}` M238 query from injected proven M240 | natural terminal 512×status0 at r511, final width240, zero status10/status20/core/model/recovery; `UNKNOWN-AT-NATURAL-BUDGET`; never restart | complete |
| Sibling W52 (external, read-only) | — | — | no live process after reboot | last durable checkpoint 417,495/16,777,216 cells (2.488464%) | unknown |

## Historical Page-21 continuation actions (superseded)

This list records the earlier irreversible continuation plan and is not the
active task list. The canonical current ranking and resume point are
`research/NEXT_ACTIONS.md`; Page 23 remains fresh while reversible inverse
discovery runs scratch-first.

1. Bind O1C-0107's fresh native/adapter/runner generation to the exact published
   Page 21 / lineage 34, manifest `91044c23…`, residency `b55e8cb2…`, activation
   ledger `cd74577f…` and v8 audit `cec84918…`.
2. Run one focused actual serialized producer→consumer gate and one zero-call
   preflight; require the real grouped certifier to reproduce `247/247` before
   command construction and add no comfort-control cycle if both pass.
3. Persist one fresh-lineage intent and consume lineage 34 exactly once, then
   classify native novelty, derived closure, model/key consequence and retained
   state. Never retry O1C-0105 or Page 20.
4. Preserve the eleven general resolution consequences as proof-sidecar memory
   until a separate proof-aware native clause channel is justified; do not
   discard them or force them through the narrower score-no-good type.
5. Pivot residency alone only after an uncensored zero-novelty result with no
   stronger output; never replay Pages 14 through 20 or sweep actions/caps. Keep
   the quotient as the exact bounded state/decoder, not an unproved CNF substitute.
6. Keep O1C-0056 fixed negative clause-role credit closed. If the causal branch
   resumes later, condition the unique exact role on outcome/utility; do not tune
   sign, scale, groups or cap.
7. Keep O1C-0054's global separable factor-bound beam closed; do not widen its
   beam, reorder pairs, raise the queue cap or tune the bound.
8. Keep O1C-0058's attended-decoy positive one-bit-delta vault closed; do not
   flip signs, tune thresholds or rerun that exact local rule. Do not extend its
   formal closure to crowd/elite consensus; the separate cheap scratch was only
   control-negative.
9. Keep APPLE-VIEW-0007's static strongest-predecessor reader closed; do not
   root-weight, threshold, retraverse or rescore its held-out panel. Its only
   retained breadcrumb converges on the active live context/action branch.
10. Reuse A325/A526 unchanged only when their native complement gate is met, and
   keep every sibling repository read-only.

## Recent attempts

| Attempt | Time | Hypothesis | Result | Claim level | Cost | Main breadcrumb | Artifact |
|---|---|---|---|---|---|---|---|
| `O1C-0232` | 2026-07-24T01:28:56+02:00 | Changing only the actual `solver.assume()` order at predeclared r192 can causally improve the first exact matched block and persist prospectively | Natural control r0..191 passes 3,840/3,840 fields and 192/192/192 parity; actual r192 selector actuation passes 12/12. Primary r192..199 has equal 32,774 conflicts, decisions `50,632→33,719` (`-33.4038%`), propagations `3,581,933,282→3,665,605,496` (`+2.3360%`), K `1.762283→2.483203` (`+40.9083%`); both arms GREEN. Prospective r192..223 is four treatment GREEN blocks versus control GREEN/NOT_GREEN/NOT_GREEN/GREEN, cumulative decisions `-27.5630%` and propagations `+10.9051%` | Primary `PROSPECTIVE_FIRST_BLOCK_CAUSAL_ASSUMPTION_ORDER_IMPROVEMENT`; top-level `PROSPECTIVE_R223_CAUSAL_ASSUMPTION_ORDER_PERSISTENCE`. Structural C/D/P only; wall descriptive/load-sensitive; no second primary/generalization/core/model/key/bit/recovery | zero new capsule science/solver calls; 62,123-byte capsule `5ea56ddf…`, generator `5e89c763…`, 27 tests, 26 frozen evidence files plus capsule mode0444, commit `a61a1f6` | Post-seal r224..239 adds two unsealed treatment GREEN/control NOT_GREEN pairs and a six-GREEN treatment run; cumulative r192..239 `D -23.1581%`, `P +13.3049%`, wall `-0.2083%` remains outside O1C-0232. Sole live arm continues unchanged to r255/terminal; no restart/signal/new arm | [Capsule](scratch/o1c0232_o1c0213_r199_causal_actuation/O1C0232_O1C0213_R223_CAUSAL_PERSISTENCE_20260724.json) / [README](scratch/o1c0232_o1c0213_r199_causal_actuation/README.md) |
| `O1C-0229..0231` | 2026-07-23T23:32:05+02:00 | The final natural budget can preserve the descriptive compounding trajectory while closing the exact M238 rung honestly | O1C-0229 sets and retains r456..463 K maximum `2.1388214351741381`; O1C-0230 seals the r479 GREEN rebound. Terminal r480..487/r488..495/r496..503/r504..511 is RP-only NOT_GREEN/GREEN/GREEN/RP-only NOT_GREEN, producing final 21 GREEN / 2 structural / 41 NOT_GREEN. Exact 512 command/receipt/ACK/checkpoint/result parity PASS; all status0, no status10/status20/core/model/key/bit/recovery, final width240/generation0, graceful `attempt_limit_512_status0` | `IMMUTABLE_ZERO_SCIENCE_O1C0167_NATURAL_512_STATUS0_TERMINAL`; `UNKNOWN-AT-NATURAL-BUDGET` | zero new science/solver calls; controller49928/native50123 naturally reaped, lock absent, stderr empty, mode0444. Terminal capsule 24,124 B / `2b7b6e0f…`, generator `75625a90…`, 29 tests, commit `6f72ba9`; O1C-0229/0230 are `aeefca37…`/`350a4b95…`, commits `02f940a`/`02b92df` | descriptive motifs remain supported and immutable, but no exact core/recovery occurred. O1C-0167 never restarts; M242/M240/resident compounding remain PROVEN; O1C-0213 is the only live science arm | [Terminal capsule](scratch/o1c0231_o1c0167_terminal_capsule/O1C0231_O1C0167_TERMINAL_CAPSULE_20260723.json) / [r463](scratch/o1c0229_o1c0167_seq463_new_kmax/O1C0229_O1C0167_SEQ463_NEW_KMAX_20260723.json) / [r479](scratch/o1c0230_o1c0167_seq479_tail_rebound/O1C0230_O1C0167_SEQ479_TAIL_REBOUND_20260723.json) |
| `O1C-0225..0228` | 2026-07-23T22:03:42+02:00 | The first six-GREEN edge can be followed by another coherent regime and exceed the retained K maximum without being promoted to an exact or causal endpoint | O1C-0225 fixes r392..399 as RP-only NOT_GREEN after six GREEN blocks; O1C-0226/O1C-0227 extend r400..431 to four GREEN blocks; O1C-0228 fixes r432..439 as RP-only and r440..447 as immediate GREEN/new overall K maximum `2.135275792738182`, `+0.204909715805801%`. CP448 is 17 GREEN / 1 structural / 38 NOT_GREEN, 448/448/448 parity PASS, all status0, no core/model/terminal in PID50123/generation0 | `IMMUTABLE_O1C0167_R447_STRICT_NEW_OVERALL_K_MAXIMUM_FIXED_BOUNDARY`; historical open boundary, subsequently closed by O1C-0231 as `UNKNOWN-AT-NATURAL-BUDGET` | zero process intervention; four immutable 14,495/14,474/14,533/14,675-byte capsules `d6ebebfe…`/`de1e70be…`/`7d2f336c…`/`11e50363…`, commits `6a412a9`/`add5fb9`/`0603718`/`c19b390` | strong descriptive recurrence/maximum evidence at that boundary; no causal routing, M238/core or key/bit recovery. Superseded by the immutable natural-512 terminal capsule; never restart O1C-0167 | [r399](scratch/o1c0225_o1c0167_seq399_six_green_edge/O1C0225_O1C0167_SEQ399_SIX_GREEN_EDGE_20260723.json) / [r415](scratch/o1c0226_o1c0167_seq415_double_green/O1C0226_O1C0167_SEQ415_DOUBLE_GREEN_20260723.json) / [r431](scratch/o1c0227_o1c0167_seq431_four_green/O1C0227_O1C0167_SEQ431_FOUR_GREEN_20260723.json) / [r447](scratch/o1c0228_o1c0167_seq447_new_kmax/O1C0228_O1C0167_SEQ447_NEW_KMAX_20260723.json) |
| `O1C-0218` | 2026-07-23T18:16:51+02:00 | The consecutive RP-only K-max trajectory can convert into another all-guard GREEN/new maximum | 288×status0 in PID50123/generation0, parity PASS and no status10/status20/core/model/terminal. r272..279 is RP-only NOT_GREEN at K/RP/RD/RW `1.8458898619500057`/`1.305296046260182`/`2.910857599803914`/`1.0559885440544123`. r280..287 is GREEN at `1.992082391218552`/`1.5902824962534021`/`2.805212382857744`/`1.0602608281267443`: third GREEN, strict new maximum `+4.175955624147543%` versus r271 and `+7.957871035168074%` versus r223; RP margin `+6.018833083560141%` | `IMMUTABLE_O1C0167_R287_THIRD_GREEN_NEW_K_MAX_EVENT`; ladder remains `OPEN` | strongest current descriptive score milestone; 9,164-byte capsule `8892d3ea…`, commit `6c1b77750537c28566b236591ef4bfe7321cd64a`. Exact 518,830-byte physical prefix `363042a2…`; 518,778-byte projection `6fff71a4…` | GREEN set exactly {r192..199, r216..223, r280..287}; continue unchanged to fixed r303, scoring r288..295/r296..303 | [Capsule](scratch/o1c0218_o1c0167_seq287_third_green_kmax/O1C0218_O1C0167_SEQ287_THIRD_GREEN_KMAX_20260723.json) |
| `O1C-0217` | 2026-07-23T17:58:00+02:00 | Resident compounding can rebound from the r255 fallback into consecutive strict overall K maxima | 272×status0 in PID50123, parity PASS and no status10/status20/core/model/terminal. r256..263 reaches K/RP/RD/RW `1.895505904368527`/`1.4335113201722323`/`2.8451383150941973`/`1.0654353791482074`, a strict new K maximum `+2.724055426764993%`. r264..271 immediately reaches `1.912228574514555`/`1.4953425930030144`/`2.6868897874703235`/`1.0482273202301429`, another `+0.8822272780838025%` and `+3.6303150648938187%` versus r223. Both pass K/RD/RW, fail only RP; latest RP needs `+0.311460866478249%` | `IMMUTABLE_O1C0167_R271_CONSECUTIVE_NEW_K_MAX_EVENT`; ladder remains `OPEN` | positive descriptive score progress; 9,532-byte capsule `0c0e22f5…`, commit `960e4bd`. Bounded LIVE/ACK and stable projections pinned; physical r263/r271 checkpoint prefixes not retained before atomic replacement and not claimed | post-capsule r272..279 is unsealed RP-only NOT_GREEN at K `1.8458898620`; live count 280×status0. Continue unchanged to fixed r287 | [Capsule](scratch/o1c0217_o1c0167_seq271_consecutive_kmax/O1C0217_O1C0167_SEQ271_CONSECUTIVE_KMAX_20260723.json) |
| `O1C-0216` | 2026-07-23T17:34:19+02:00 | The fixed r255 boundary can be sealed without converting two NOT_GREEN blocks into a permanent trajectory verdict | 256×status0 in PID50123, parity PASS and no status10/status20/core/model/terminal. r240..247 is NOT_GREEN at K/RP/RD/RW `1.7150643049488035`/`1.3365126195088841`/`2.8726220971266434`/`1.142471492425425`; r248..255 is NOT_GREEN at `1.4630019989483223`/`1.316669079752057`/`2.7145607272857553`/`1.2922399990519438`. GREEN set and r223 maximum unchanged | `IMMUTABLE_O1C0167_R255_FIXED_BOUNDARY_NO_NEW_GREEN_OR_K_MAX_STATUS0`; ladder remains `OPEN` | descriptive fixed boundary; 7,952-byte capsule `99f2d3f5…`, commit `882b104fd18eaa1f4282f5cf0a532c6a99b8d4ac` | O1C-0217 subsequently records consecutive strict new K maxima through r271 | [Capsule](scratch/o1c0216_o1c0167_seq255_boundary/O1C0216_O1C0167_SEQ255_BOUNDARY_20260723.json) |
| `O1C-0215` | 2026-07-23T17:12:24+02:00 | The fixed r239 boundary can preserve the post-second-GREEN regime without inventing a new GREEN, maximum or endpoint | r0..239 are 240 receipts/ACK/checkpoint attempts, all status0 in PID50123 with parity PASS and no SAT/core/model/terminal. r224..231 is NOT_GREEN at K/RP/RD/RW `1.7901377054380596`/`1.4642063594979413`/`2.7173055424903376`/`1.1142533322796657`: only RP fails, by `2.444576221778731%`. r232..239 is NOT_GREEN at `1.5704154128274683`/`1.1517249048708902`/`2.524350866235212`/`1.0857621284354322`: K/RP fail. Best and GREEN set remain r216..223 K `1.8452405295854866` and {r192..199, r216..223} | `IMMUTABLE_O1C0167_R239_FIXED_BOUNDARY_NO_NEW_GREEN_OR_K_MAX_STATUS0`; ladder remains `OPEN` | descriptive fixed boundary, zero exact core/key/process action; 7,693-byte capsule `facf3924…`, parent ledger `ea7f0b5`, commit `ca15a49`; `make all` and independent audit PASS | post-capsule r240..247 is separately unsealed NOT_GREEN at `1.7150643049`/`1.3365126195`/`2.8726220971`/`1.1424714924`; live count 248×status0, same PID, parity PASS, no core/model. Continue unchanged to fixed r255 | [Capsule](scratch/o1c0215_o1c0167_seq239_boundary/O1C0215_O1C0167_SEQ239_BOUNDARY_20260723.json) |
| `O1C-0213` | 2026-07-23T20:34:44+02:00 | The proven assumption actuator can run as an isolated natural-prefix arm without touching O1C-0167 | Corrected v2 passed 14/14 after v1's pre-science footer defect. One controller/native pair PID15998/16108 launched nice10/one-thread CPU-only with no GPU/MPS/Metal; r0 natural matched all 30 comparable O1C-0167 scientific fields | historical mechanism/preflight state, superseded scientifically by O1C-0232's exact first-block causal support and prospective r223 persistence | v2 capsule `8d2fa689…`, payload `74980069…`, commit `eb67423`; launch gate `04f873f0…`, commit `924a4f9` | O1C-0232 consumed the fixed r191/r192/r199 checks without restart. The arm remains the sole live science under the unchanged 512-window budget; continue only to r255/terminal, with no signal or concurrent arm | [v2 capsule](scratch/o1c0213_assumption_crossover_arm_preflight/O1C0213_ASSUMPTION_CROSSOVER_PARALLEL_PREFLIGHT_CAPSULE_20260723T203250+0200.json) / [Gate](scratch/o1c0213_assumption_crossover_arm_preflight/O1C0213_PARALLEL_RESOURCE_GATE.json) |
| `O1C-0214` | 2026-07-23T16:52:50+02:00 | A second all-guard regime can recur after two NOT_GREEN blocks and set a new K maximum without becoming an exact endpoint | 224×status0; no SAT/core/model/terminal. r208..215 is NOT_GREEN at K/RP/RD/RW `1.4793032144405938`/`1.2675862677598395`/`2.3144045036000085`/`1.157847053398658`. r216..223 is the second GREEN at `1.8452405295854866`/`1.6012867594117157`/`2.781424190066079`/`1.143708068541117` and raises the overall K maximum `3.6048372343324834%` | `IMMUTABLE_O1C0167_R223_SECOND_GREEN_NEW_K_MAX_EVENT`; ladder remains `OPEN` | descriptive recurrence/new-K signal, zero exact core/key/process action; 7,642-byte capsule `34a6d2b0…`, commit `7ea440b` | two GREEN blocks separated by two NOT_GREEN blocks show recurrent score regimes; current arm remains static natural feed. Continue unchanged to fixed r239 or earlier status10/status20/nonzero-core/key-model/new-overall-K event | [Capsule](scratch/o1c0214_o1c0167_seq223_second_green_kmax/O1C0214_O1C0167_SEQ223_SECOND_GREEN_KMAX_20260723.json) |
| `O1C-0212` | 2026-07-23T16:32:26+02:00 | The fixed r207 boundary can localize the first GREEN without erasing it or promoting it to an endpoint | 208×status0; no SAT/core/model/terminal. r200..207 is NOT_GREEN at K/RP/RD/RW `1.6978845546541814`/`1.4375931501612194`/`2.3546443682451734`/`1.0836087451321574`; K/RP fail and RD/RW pass. K/RP fall `3.6542860202788934%`/`6.47391932736635%` from r192..199 | `IMMUTABLE_O1C0167_R207_POST_FIRST_GREEN_NOT_GREEN_BOUNDARY`; ladder remains `OPEN` | descriptive score localization, zero exact core/key/process action; 6,324-byte capsule `c147bfd7…`, commit `006c639` | first GREEN is preserved but not immediately repeated; current arm remains static natural feed. Continue unchanged to fixed r223 or earlier status10/status20/nonzero-core/key-model/new-overall-K event | [Capsule](scratch/o1c0212_o1c0167_seq207_post_green_fallback/O1C0212_O1C0167_SEQ207_POST_GREEN_FALLBACK_20260723.json) |
| `O1C-0211` | 2026-07-23T16:22:10+02:00 | A predeclared all-guard event can be sealed at r199 without converting a descriptive score into an exact endpoint or route | 200×status0; no SAT/core/model/terminal. r192..199 is O1C-0167's first GREEN at K/RP/RD/RW `1.7622834317378695`/`1.5371040246978602`/`2.430599413846654`/`1.0968129413804935`; RP rebounds `25.24230312802335%` from r184..191 while K remains `-1.0529602084028995%` below the retained r175 maximum | `IMMUTABLE_O1C0167_R199_FIRST_GREEN_BLOCK_EVENT`; ladder remains `OPEN` | descriptive first-GREEN signal, zero exact core/key/process action; 6,552-byte capsule `1c3f47ba…`, commit `9f3175a` | GREEN arrives by RP rebound, not a new K maximum; O1C-0210 was not used and the current arm remains static natural feed. Continue unchanged to fixed r207 or earlier status10/status20/nonzero-core/key-model event | [Capsule](scratch/o1c0211_o1c0167_seq199_first_green/O1C0211_O1C0167_SEQ199_FIRST_GREEN_20260723.json) |
| `O1C-0210` | 2026-07-23T16:17:20+02:00 | The authenticated living selector can be connected to the actual `solver.assume()` order at one frozen crossover without altering variables, mask or literals | The now-completed O1C-0167 receipts `selector.variables` but assumed through static `feed_order_.variables`. The isolated native preserves natural default, accepts crossover exactly at sequence192 and feeds r192+ through selector order; malformed orders, cutoffs and partial batches fail closed. `make test`, `make isolation-test` and `make capsule` pass | `PROVEN` implementation mechanism; `READY_FOR_FUTURE_ARM_SEALING_NO_LAUNCH` | zero scientific calls; 4,129-byte capsule `686f3f98…`, payload `26b3028d…`, commit `51c04b2` | Selector authentication was not assumption actuation in PID50123; the isolated actuator closes that gap but could not retrofit the completed process and proves no cryptanalytic efficacy/core/key/bit | [Capsule](scratch/o1c0210_assumption_feed_crossover/O1C0210_ASSUMPTION_FEED_CROSSOVER_PREFLIGHT_CAPSULE_20260723T161720+0200.json) |
| `O1C-0209` | 2026-07-23T16:09:53+02:00 | The fixed r191 fallback can preserve post-maximum cooling without treating it as permanent trajectory failure | 192×status0; no SAT/core/model/GREEN/terminal. r176..183/r184..191 are NOT_GREEN at K `1.690867969795826`/`1.560288054523439`; both fail K/RP and pass RD/RW. Best remains r168..175 K `1.7810370430986135` | `IMMUTABLE_O1C0167_R191_FIXED_BOUNDARY_POST_KMAX_FALLBACK`; local `UNKNOWN_AT_R191`, ladder remains `OPEN` | descriptive cooling signal, zero exact core/key/process action; 6,660-byte capsule `9c727e38…`, commit `671f408` | Two post-peak cooling blocks are not a permanent verdict; O1C-0211 later rebounds to first GREEN at r199 | [Capsule](scratch/o1c0209_o1c0167_seq191_fallback/O1C0209_O1C0167_SEQ191_FALLBACK_20260723.json) |
| `O1C-0208` | 2026-07-23T15:52:05+02:00 | The fixed r175 boundary can seal the first adjacent K-gate/3-of-4 pair without calling it GREEN | 176×status0; no SAT/core/model/GREEN; r160..167/r168..175 K `1.7658520961`/`1.7810370431`, both K/RD/RW pass and RP-only fail; latter strict new overall maximum. Two adjacent K-gate/3-of-4 blocks, no GREEN | `IMMUTABLE_O1C0167_R175_FIXED_BOUNDARY_NEW_K_MAX_RP_ONLY_FAIL`; local `UNKNOWN_AT_R175`, ladder remains `OPEN` | descriptive adjacent-gate/new-K signal, zero exact core/key/process action; 7,642-byte capsule `902718bb…`, commit `e2d6350` | continue unchanged to fixed r191 or earlier terminal/SAT/core/model/first-GREEN event | [Capsule](scratch/o1c0208_o1c0167_seq175_kmax_no_green/O1C0208_O1C0167_SEQ175_KMAX_NO_GREEN_20260723.json) |
| `O1C-0207` | 2026-07-23T15:32:00+02:00 | The fixed r159 boundary can seal O1C-0167's first K-gate/3-of-4 guard pass without calling it GREEN | 160×status0; no SAT/core/model/GREEN; r144..151 K `1.7522379130` is the fourth consecutive strict maximum and first K≥1.75: K/RD/RW pass, RP `1.462802815874` alone fails by `0.037197184126`; r152..159 cools to `1.5973679658`, still `+14.189906773175%` over O1C-0202 best; tail adjacent false | `IMMUTABLE_O1C0167_R159_FIXED_BOUNDARY_FIRST_K_GATE_PASS_RP_ONLY_FAIL`; local `UNKNOWN_AT_R159`, ladder remains `OPEN` | descriptive first-K-gate signal, zero exact core/key/process action; 6,190-byte capsule `4d5b7d16…`, commit `f4b2661` | O1C-0208 later extends the sealed prefix through r175 | [Capsule](scratch/o1c0207_o1c0167_seq159_first_k_gate/O1C0207_O1C0167_SEQ159_FIRST_K_GATE_20260723.json) |
| `O1C-0206` | 2026-07-23T15:13:20+02:00 | The fixed r143 boundary can preserve a near-GREEN strict K chain without promoting it to GREEN | 144×status0; no SAT/core/model/GREEN; r128..135/r136..143 are NOT_GREEN at K `1.5870841602`/`1.7183272425`; together with r120..127 they form three consecutive strict maxima. Last is `+8.269446925108%` over r135 and `0.031672757503093` below K=1.75; RP/K fail, RD/RW pass, tail adjacent false | `IMMUTABLE_O1C0167_R143_FIXED_BOUNDARY_NEAR_GREEN_NEW_K_MAX_NO_GREEN`; local `UNKNOWN_AT_R143`, ladder remains `OPEN` | descriptive near-GREEN/new-K signal, zero exact core/key/process action; 6,214-byte capsule `6901c7cd…`, commit `5dbd623` | O1C-0207 later extends the sealed prefix through r159 | [Capsule](scratch/o1c0206_o1c0167_seq143_near_green_kmax/O1C0206_O1C0167_SEQ143_NEAR_GREEN_KMAX_20260723.json) |
| `O1C-0205` | 2026-07-23T14:55:14+02:00 | The fixed r127 boundary can capture a post-plateau strict rebound without relabeling it GREEN | 128×status0; no SAT/core/model/GREEN; r112..119 is NOT_GREEN at K `1.4784954010`; r120..127 is a strict new overall maximum `1.5634132857`, `+0.892432384283%` over r95 and `+11.762612728885%` over O1C-0202's best; RD/RW pass while RP/K fail; tail adjacent flags false | `IMMUTABLE_O1C0167_R127_FIXED_BOUNDARY_REBOUND_NEW_K_MAX_NO_GREEN`; local `UNKNOWN_AT_R127`, ladder remains `OPEN` | descriptive rebound/new-K signal, zero exact core/key/process action; 5,607-byte capsule `084f9705…`, commit `082be9c` | O1C-0206 later extends the sealed prefix through r143 | [Capsule](scratch/o1c0205_o1c0167_seq127_kmax_fallback/O1C0205_O1C0167_SEQ127_KMAX_FALLBACK_20260723.json) |
| `O1C-0204` | 2026-07-23T14:37:46+02:00 | The fixed r111 boundary can distinguish local cooling from loss of the retained r95 signal | 112×status0; no SAT/core/model/GREEN; r96..103/r104..111 are NOT_GREEN at K `1.5189337314`/`1.4797582787`, `-1.977986119688%`/`-4.506112723359%` from the r95 peak; the closing block remains `+5.782426783256%` above O1C-0202's best; tail adjacent flags false | `IMMUTABLE_O1C0167_R111_FIXED_BOUNDARY_COOLING_NO_GREEN`; local `UNKNOWN_AT_R111`, ladder remains `OPEN` | descriptive cooling signal, zero exact core/key/process action; 5,288-byte capsule `1c85b6a7…`, commit `42318fc` | O1C-0205 later extends the sealed prefix through r127 | [Capsule](scratch/o1c0204_o1c0167_seq111_fallback/O1C0204_O1C0167_SEQ111_FALLBACK_20260723.json) |
| `O1C-0203` | 2026-07-23T14:19:14+02:00 | The fixed r95 boundary can preserve a genuine K-trajectory improvement without misclassifying it as GREEN or a route | 96×status0; no SAT/core/model/GREEN; r80..87/r88..95 set successive maxima `1.4976020508`/`1.5495842937`, `+10.774029416992%` versus the prior best; RD/RW pass while RP/K fail; all adjacent flags false | `IMMUTABLE_O1C0167_R95_FIXED_BOUNDARY_NEW_K_MAX_NO_GREEN`; local `UNKNOWN_AT_R95`, ladder remains `OPEN` | descriptive K-max signal, zero exact core/key/process action; 7,647-byte capsule `503d3322…`, commit `f2d3606` | O1C-0204 later extends the sealed prefix through r111 | [Capsule](scratch/o1c0203_o1c0167_seq095_kmax_fallback/O1C0203_O1C0167_SEQ095_KMAX_FALLBACK_20260723.json) |
| `O1C-0202` | 2026-07-23T13:49:28+02:00 | The fixed r63 boundary can be sealed without promoting a non-GREEN trajectory into a route | 64×status0; no SAT/core/model/GREEN; seven NOT_GREEN blocks, best K `1.3988696645` at r48..55; all adjacent flags false | `IMMUTABLE_ZERO_SCIENCE_O1C0167_R63_FIXED_BOUNDARY_NO_GREEN`; local `UNKNOWN_AT_R63`, ladder remains `OPEN` | zero new science/action; 6,542-byte capsule `86ec8166…`, commit `7f5d86b12f197516a362a498b9bd230667b0e961` | O1C-0203 later extends the sealed prefix through r95 | [Capsule](scratch/o1c0202_o1c0167_seq063_fallback/O1C0202_O1C0167_SEQ063_FALLBACK_20260723.json) |
| `O1C-0201` | 2026-07-23T13:32:46+02:00 | The endpoint-consistent O1C-0197 envelope can be evaluated on the separately authorized O1C-0167 pilot without controlling its ladder | r0..15 are 16×status0; `L15>1`, `U15>1`, decision violations r8/r9; first O1C-0169 block NOT_GREEN at K `1.1447460951622164` | `IMMUTABLE_ZERO_SCIENCE_O1C0167_R15_STRICT_PILOT_FAIL`; local filter result only | zero new calls/process action; 6,139-byte capsule `75722db4…`, commit `41e224caac483a84a4fae41dbe5ca5adf804e5e1` | strict filter FAIL does not revoke independent ladder authorization; O1C-0202 later seals r63 | [Capsule](scratch/o1c0201_o1c0167_seq015_pilot/O1C0201_O1C0167_SEQ015_PILOT_20260723.json) |
| `O1C-0200` | 2026-07-23T12:32:17+02:00 | O1C-0166 can close naturally and self-contain its terminal evidence without replay | 512×status0, zero status10/status20/core/model/recovery; final width240, `attempt_limit_512_status0` | `IMMUTABLE_ZERO_SCIENCE_O1C0166_NATURAL_512_STATUS0_TERMINAL`; `UNKNOWN-AT-NATURAL-BUDGET` | zero new calls; capsule `dc52c1d9…`, generator `3bd55a22…`, commit `b5bdd3f259e2bee3d36b4ebba3c34eabc361079e` | O1C-0197 becomes endpoint-consistent only; O1C-0167 still requires its independent preflight | [Capsule](scratch/o1c0200_o1c0166_terminal_capsule/O1C0200_O1C0166_TERMINAL_CAPSULE_20260723.json) |
| `O1C-0199` | 2026-07-23T11:47:33+02:00 | The absolute r479 fallback can be sealed without promoting below-maximum GREEN blocks | 480×status0; r471/r479 K `2.4538273464447293`/`2.4274541842779676`, below r463 maximum `2.5278320875425995` | `IMMUTABLE_ZERO_SCIENCE_R479_FIXED_FALLBACK`; descriptive only | zero calls/action; 28 LIVE/ACK preads / 10,347,333 bytes; capsule `be7b04e9…`, generator `6f9a5dbd…`, commit `f4191f56b7c837bf6b34bae151ccfbbaaaba994f` | r479 fallback is sole trigger; terminal/fixed boundary r511 | [Capsule](scratch/o1c0199_o1c0166_seq479_fallback/O1C0199_O1C0166_SEQ479_FALLBACK_20260723.json) |
| `O1C-0198` | 2026-07-23T11:24:05+02:00 | Continued compounding can exceed r447 before the retained r479 fallback | 464×status0; block456..463 raises K to `2.5278320875425995`, exact K-squared `548851196195577490324480/85893078849884279259183` | `IMMUTABLE_ZERO_SCIENCE_R463_PREDEFINED_NEW_K_MAXIMUM_EVENT`; descriptive only | zero calls/action; 26 LIVE/ACK preads / 9,286,076 bytes; capsule `9be5d8c3…`, generator `ad02e928…`, commit `26a51025edf8a3ec5dbcda3b58099d7a530591cd` | strict new K is the sole trigger; r479 fallback remains fixed | [Capsule](scratch/o1c0198_o1c0166_seq463_kmax/O1C0198_O1C0166_SEQ463_KMAX_20260723.json) |
| `O1C-0197` | 2026-07-23T11:31:56+02:00 | A joint per-receipt worst-case envelope may provide a stricter prospective pilot filter than separate window medians | strict pass `L15>1 && U15<1`; O1C-0161 retrospective pass, O1C-0162/O1C-0166 fail; natural O1C-0166 status0 terminal later supplies endpoint consistency | `DISCOVERY_ONLY_PROSPECTIVE_PILOT_FILTER`; no routing or prediction claim | zero solver/process action; capsule `65d13697…`, commit `87eba005e8880f9bca3737336a1a72ec42420bc4` | separately frozen O1C-0167 pilot is allowed but later fails strictly; no long-run authority follows from the filter | [Capsule](scratch/o1c0197_baseline_dominance_envelope/O1C0197_BASELINE_DOMINANCE_ENVELOPE_20260723.json) |
| `O1C-0196` | 2026-07-23T11:00:03+02:00 | The r447 fallback and first strict new maximum since r415 can be sealed as co-events | 448×status0; block440..447 K `2.463399808900144`, K-squared `255181887777173288960/42051359329170343059` | `IMMUTABLE_ZERO_SCIENCE_R447_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT`; descriptive only | zero calls/action; 24 LIVE/ACK preads / 8,260,195 bytes; capsule `94f40057…`, generator `2a755c9d…`, commit `084281996291b8880edc99ef9d8b0c1c6a28ba3c` | fallback and new K are co-events, neither sole; r479 remains fixed | [Capsule](scratch/o1c0196_o1c0166_seq447_fallback_kmax/O1C0196_O1C0166_SEQ447_FALLBACK_KMAX_20260723.json) |
| `O1C-0195` | 2026-07-23T10:13:48+02:00 | The prospectively fixed r415 fallback and a strict new K maximum can be sealed as one co-event without treating either trigger as sole or promoting the GREEN streak into a route | 416 contiguous status0 receipts; block408..415 K `2.4132442581270843`, K-squared `711774902629044014609981440/122219388791774615347207253`, exact positive delta `530250664581001450512260448122880/4532190340661712456319739141170501` over r407; all guards GREEN; no terminal/SAT/core/model/recovery | `IMMUTABLE_ZERO_SCIENCE_R415_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT`; descriptive only; fixed fallback and strict new maximum are sealing co-events, neither sole | zero endpoint/action claim; 21/21 tests; full regeneration 22 preads / 7,269,690 bytes / 3,288 ACK occurrences / 416 unique receipts; 19,707-byte capsule `cb9715ce…`, generator `bd4f0b68…`, commit `cafe25c5dbc57af6b7f7e23ec3f93d019c32cfdb` | ten GREEN blocks336..415 remain descriptive and define no triple-or-longer routing policy; observe next at fixed fallback r447 or an earlier event | [Capsule](scratch/o1c0195_o1c0166_seq415_fallback_kmax/O1C0195_O1C0166_SEQ415_FALLBACK_KMAX_20260723.json) |
| `O1C-0194` | 2026-07-23T10:01:42+02:00 | Continued resident compounding can exceed r247's retained maximum before the fixed r415 fallback | 408 contiguous status0 receipts; block400..407 K `2.3888807614847307`, K-squared `344558569565038392166400/60377358658037515985089`, exact positive delta `132689877505475494613957273600/2255758436445580976681394143911` over r247; all guards GREEN; no terminal/SAT/core/model/recovery | `IMMUTABLE_ZERO_SCIENCE_R407_PREDEFINED_NEW_K_MAXIMUM_EVENT`; descriptive only; strict new K is the sole sealing trigger | zero endpoint/action claim; 21/21 tests; full regeneration 20 preads / 6,349,938 bytes / 2,872 ACK occurrences; capsule `f733263b…`, generator `79681399…`, commit `30ab5de` | nine GREEN blocks336..407 remain a descriptive streak; O1C-0195 later consumes the r415 fallback together with another strict new maximum | [Capsule](scratch/o1c0194_o1c0166_seq407_kmax/O1C0194_O1C0166_SEQ407_KMAX_20260723.json) |
| `O1C-0193` | 2026-07-23T09:26:08+02:00 | The absolute r383 fallback can be sealed while retaining a longer GREEN streak strictly as descriptive evidence | 384 contiguous status0 receipts; blocks352..359/360..367/368..375/376..383 are GREEN at K `2.279219065291073`/`2.1083270002180887`/`2.2787972339597613`/`2.2875246023047517`, all below r247; no terminal/SAT/new maximum/core/model/recovery | `IMMUTABLE_ZERO_SCIENCE_R383_FIXED_FALLBACK`; descriptive only; r383 fallback is the sole sealing trigger | zero endpoint/action claim; 22/22 tests; full regeneration 18 preads / 5,447,874 bytes / 2,464 ACK occurrences; capsule `4ff7a252…`, generator `41f2a7b9…`, commit `3d71c6de67e302aebab725d0b042003cf1cff83a` | O1C-0194/O1C-0195 later seal the r407/r415 new maxima; r415 is also the next fixed-fallback co-event | [Capsule](scratch/o1c0193_o1c0166_seq383_fallback/O1C0193_O1C0166_SEQ383_FALLBACK_20260723.json) |
| `O1C-0192` | 2026-07-23T08:38:12+02:00 | The absolute r351 fallback can be sealed without promoting a renewed adjacent-double-GREEN breadcrumb into an event | 352 contiguous status0 receipts; blocks320..327/328..335 are NOT_GREEN solely RP, then blocks336..343/344..351 are GREEN at K `2.167950473686391`/`2.1382424469109433`, both below r247; no terminal/SAT/new maximum/core/model/recovery | `IMMUTABLE_ZERO_SCIENCE_R351_FIXED_FALLBACK`; descriptive only; r351 fallback is the sole sealing trigger | zero endpoint/action claim; 20/20 tests; full regeneration 16 preads / 4,598,874 bytes / 2,080 ACK occurrences; capsule `c8b9fa4e…`, generator `6827f421…`, commit `f1b1d847fad129a6404d6c0b86a978afd4bab124` | blocks336..343/344..351 are an adjacent-double-GREEN breadcrumb only; r383 is later consumed by O1C-0193 | [Capsule](scratch/o1c0192_o1c0166_seq351_fallback/O1C0192_O1C0166_SEQ351_FALLBACK_20260723.json) |
| `O1C-0191` | 2026-07-23T07:54:01+02:00 | The absolute r319 fallback can be sealed independently when a repeat-GREEN block remains below the retained maximum | 320 contiguous status0 receipts; block312..319 K `2.252948656187314`, K-squared `269354821551143177820250/53066710218926868582477`, all guards GREEN but below r247; preceding block NOT_GREEN; no terminal/SAT/new maximum/core/model/recovery | `IMMUTABLE_ZERO_SCIENCE_R319_FIXED_FALLBACK`; descriptive only; r319 fallback is the sole sealing trigger | zero endpoint/action claim; 18/18 tests; full regeneration 14 preads / 3,820,630 bytes / 1,728 ACK occurrences; capsule `1b47f885…`, generator `d86a056c…`, commit `837026a03b6f3935829e8a7c02dc19d8d23c2ce0` | repeat GREEN below r247 creates no adjacent pair or metric event; r351 is later consumed by O1C-0192 | [Capsule](scratch/o1c0191_o1c0166_seq319_fallback/O1C0191_O1C0166_SEQ319_FALLBACK_20260723.json) |
| `O1C-0190` | 2026-07-23T07:10:13+02:00 | The absolute r287 fallback can be sealed without promoting an adjacent-double-GREEN breadcrumb into a metric event | 288 contiguous status0 receipts; block280..287 K `2.2376865449562344`, K-squared `199485339118097760788480/39839371859827316107599`, all guards GREEN but below r247; no terminal/SAT/new maximum/core/model/recovery | `IMMUTABLE_ZERO_SCIENCE_R287_FIXED_FALLBACK`; descriptive only; r287 fallback is the sole sealing trigger | zero endpoint/action claim; 13/13 tests; full regeneration 12 preads / 3,113,140 bytes / 1,408 ACK occurrences; commit `df3b53b01059a49c1727c21b04010ef9e4f84e6b` | blocks272..279/280..287 are a positive descriptive adjacent-double-GREEN breadcrumb only; next fixed fallback r319; bounded continuation through r311 is 312×status0 with no later event | [Capsule](scratch/o1c0190_o1c0166_seq287_fallback/O1C0190_O1C0166_SEQ287_FALLBACK_20260723.json) |
| `O1C-0189` | 2026-07-23T06:27:59+02:00 | The absolute r255 fallback can be sealed independently while retaining adjacent all-GREEN blocks as a bounded breadcrumb | 256 contiguous status0 receipts; blocks240..247/248..255 K `2.376537093971352`/`2.2368804157599635`, all guards GREEN; no terminal/SAT/new maximum/core/model/recovery | `IMMUTABLE_ZERO_SCIENCE_R255_FIXED_FALLBACK`; descriptive only; r255 fallback is the sole sealing trigger | zero endpoint/action claim; 16/16 tests; full regeneration 10 preads / 2,476,403 bytes / 1,120 ACK occurrences; commit `d417fee8fcc56a0c9302b7aa38a429cfa155de12` | `POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY`; r287 later consumes the next fixed fallback | [Capsule](scratch/o1c0189_o1c0166_seq255_fallback/O1C0189_O1C0166_SEQ255_FALLBACK_20260723.json) |
| `O1C-0188` | 2026-07-23T06:17:43+02:00 | Continued resident compounding can exceed r199's maximum before the fixed r255 fallback | 248 contiguous status0 receipts; block240..247 K `2.376537093971352`, K-squared `343568826580407482880000/60830944122266382384983`, `+24.8625%` versus r199; all guards GREEN; no terminal/SAT/core/model/recovery | `IMMUTABLE_ZERO_SCIENCE_R247_PREDEFINED_NEW_K_MAXIMUM_EVENT`; descriptive only; new K is the sole event | zero endpoint/action claim; 18/18 tests; full regeneration 8 preads / 1,910,418 bytes / 864 ACK occurrences; commit `f24b89f0355fedf2787dd1af166bed26097fac5d` | strict r247 maximum consumed without resetting r255; that fallback is later sealed by O1C-0189 | [Capsule](scratch/o1c0188_o1c0166_seq247_kmax/O1C0188_O1C0166_SEQ247_KMAX_20260723.json) |
| `O1C-0187` | 2026-07-23T05:49:47+02:00 | The absolute r223 fallback can be sealed without promoting repeat GREEN below the retained maximum into another event | 224 contiguous status0 receipts; block216..223 K `2.097090103983019`, K-squared `472417785879752981905/107421709184239073592`, all guards `T/T/T/T`, repeat GREEN but exact below-max delta `-561369467077958168687462335/4471924610825255070069774264`; no terminal/SAT/new maximum | `IMMUTABLE_ZERO_SCIENCE_R223_FIXED_FALLBACK`; descriptive only; r223 fallback is the sole event | zero endpoint/action claim; 11/11 tests plus independent audit; full regeneration 6 preads / 1,362,121 bytes; commit `6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8` | the next r247 new-K event and r255 fixed fallback are subsequently consumed by O1C-0188/O1C-0189 | [Capsule](scratch/o1c0187_o1c0166_seq223_fallback/O1C0187_O1C0166_SEQ223_FALLBACK_20260723.json) |
| `O1C-0186` | 2026-07-23T05:22:06+02:00 | Continued resident compounding can exceed r175's maximum before the next fixed fallback | 200 contiguous status0 receipts; block192..199 K `2.126809550829623`, K-squared `919786329448894273372160/203343243489689663062467`, exact positive K-squared delta `670107540447172511011707620105/1491307553845261586899675354914`; guards `T/F/T/T`, NOT_GREEN solely RP; no terminal/SAT | `IMMUTABLE_ZERO_SCIENCE_R199_PREDEFINED_NEW_K_MAXIMUM_EVENT`; descriptive only | zero endpoint/action claim; 21/21 tests plus independent audit; commit `c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8` | strict new maximum consumed without changing the absolute r223 fallback; live continuation through r215 is 216×status0 with no later event | [Capsule](scratch/o1c0186_o1c0166_seq199_kmax/O1C0186_O1C0166_SEQ199_KMAX_20260723.json) |
| `O1C-0185` | 2026-07-23T05:07:15+02:00 | The prospectively fixed r191 fallback can be sealed independently when no metric or terminal event fires | 192 contiguous status0 receipts; block184..191 K `1.951505769979`, K-squared `29951979169012565346304/7864766724874327092171`; guards K/RP/RD/RW `T/F/T/T`, NOT_GREEN solely RP, below r175 max; no terminal/SAT | immutable zero-science r191 fixed-fallback checkpoint; descriptive only | zero new science/process action; capsule `2956509c…`, generator `d8163e31…`, commit `573ad3f0fe312432368151302fd72b977da6e22e` | r191 fires solely because it was fixed prospectively; next fallback r223 | [Capsule](scratch/o1c0185_o1c0166_seq191_fallback/O1C0185_O1C0166_SEQ191_FALLBACK_20260723.json) |
| `O1C-0184` | 2026-07-23 | The terminal O1C-0155 evidence can be frozen into a self-contained, immutable, replayable package | byte-exact 445,999-byte transcript SHA `ac26ec91…` plus 1,566-byte result SHA `adf08537…`; 489 queries, final width244, `0/1/488`, zero accepted shrinks, terminal local no-gain | `ZERO_SCIENCE_TERMINAL_LOCAL_NO_GAIN_ENDPOINT_EVIDENCE`; living mechanism remains separately PROVEN | zero solver/scientific/process action; 14/14 package tests plus 19/19 independent fresh-Git archive audit; initial commit `e0422be`, reproducibility repair `6bb801b` | terminal provenance no longer depends on untracked live research files; materializes 0644 then enforces 0444 after hash verification | [Capsule](scratch/o1c0184_o1c0155_terminal_capsule/O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json) |
| `O1C-0183` | 2026-07-23 04:48 | Continued resident compounding can raise the K maximum again after a non-event block | 276,471-byte header+r0..175 / SHA `a8458a89…`; r167 K `1.896215`, NOT_GREEN solely RP; r175 RP/RD/RW/K `1.632679/2.495270/0.364222/2.018409`, repeat GREEN/new max; 176×status0 | immutable zero-science r175 repeat-GREEN/new-K checkpoint; descriptive only | zero solver/process/command/ACK/selector action; commit `7fca50f` | repeat GREEN is not a new first-GREEN trigger; the strict K increase is consumed; next fallback r191 | [Capsule](scratch/o1c0183_o1c0166_seq175_kmax_green/O1C0183_O1C0166_SEQ175_KMAX_GREEN_20260723.json) |
| `O1C-0182` | 2026-07-23 04:27 | A prospectively fixed r159 fallback can be sealed independently of its metric state while preserving an intervening new-K event | 251,399-byte header+r0..159 / SHA `886bedd1…`; r151 RP/RD/RW/K `1.444379/2.791947/0.371539/2.008141`, new max and NOT_GREEN solely RP; r159 K `1.914858`, below max/no metric event but fixed fallback; 160×status0 | immutable zero-science r151-K-max/r159-fallback checkpoint | zero solver/process/command/ACK/selector action; 18/18 tests; independent audit PASS; commit `59c99c5` | K crosses 2 without meeting the conjunction; fixed fallback is honored without a negative routing claim; next fallback r191 | [Capsule](scratch/o1c0182_o1c0166_seq159_kmax_fallback/O1C0182_O1C0166_SEQ159_KMAX_FALLBACK_20260723.json) |
| `O1C-0181` | 2026-07-23 04:24 | New K maxima after first-GREEN can be sealed without inventing unavailable reference scores | 226,327-byte header+r0..143 / SHA `913f1134…`; r135 K `1.884428` NOT_GREEN solely RP; r143 RP/RD/RW/K `1.510174/2.353585/0.387287/1.885291`, repeat GREEN and second new max; 144×status0 | immutable zero-science K-max-chain checkpoint | zero solver/process/command/ACK/selector action; 18/18 tests; commit `3912996` | Trajectory continues strengthening after first-GREEN; no comparator beyond r127, endpoint or routing claim; fallback remains r159 | [Capsule](scratch/o1c0181_o1c0166_seq143_kmax_chain/O1C0181_O1C0166_SEQ143_KMAX_CHAIN_20260723.json) |
| `O1C-0168` | 2026-07-23 04:19 | A fresh process reproduces O1C-0161 r0/status0 under the exact frozen identity while resident continuity alone reaches r106/status20 | Fresh status0 scientific SHA `8fe82d22…` exactly equals archived r0, `mismatch_fields=[]`; 4,097 conflicts / 16,104 decisions / 230,175,886 propagations / 43.712642 s native, one query, exact ACK/STOP/footer | `PROVEN` causal memory-on/off benefit for this exact M240 identity/equal-total-budget geometry only | one scientific query; 44.063026 s total; PID 94781 reaped; independent audit PASS; commit `30a2bf0`; no key/gain/recovery | Cold restart is deterministically r0 while retained one-PID state compounds to exact status20 at r106; no cross-query generalization | [Result](scratch/o1c0168_m240_memory_off_control/O1C0168_M240_MEMORY_OFF_CONTROL_20260722_RESULT.json) |
| `O1C-0155` | 2026-07-23 04:07 | The resident receipt-before-command hierarchy can continue through UNKNOWNs and terminate naturally without losing its bounded living state | Footer query_count489, final width244, SAT/UNSAT/UNKNOWN `0/1/488`, accepted shrinks0, `hierarchical_deletion_complete`; PID74006 gone | living mechanism remains `PROVEN`; terminal no-gain endpoint | 1,999,165 conflicts / 3,994,677 decisions / 191,460,476,799 propagations / 816,660,480 B peak; no key/recovery | Branch completes honestly with no strict subset; O1C-0184 freezes the full evidence package; its freed core enables the one-call O1C-0168 discriminator | [O1C-0184 capsule](scratch/o1c0184_o1c0155_terminal_capsule/O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json) |
| `O1C-0180` | 2026-07-23 04:00 | The fixed r127 fallback can preserve every prospectively defined event without reading later live bytes | Header+r0..127 is 201,255 B / SHA `bc586cb1…`; `112..119` sets K max `1.801030703063` but misses RP, `120..127` is first GREEN at RP/RD/RW/K `1.517800/2.038073/0.400184/1.758803`; 128×status0 | immutable zero-science dual-event checkpoint | zero solver/process/command/ACK/selector action; 19/19 tests; commit `b4dfcd6` | First-GREEN is consumed without stopping the live PID; same-horizon O1C-0162 stays NOT_GREEN, and next events are terminal/SAT, K>`1.8010307030625372`, or r159 | [Capsule](scratch/o1c0180_o1c0166_seq127_fallback/O1C0180_O1C0166_SEQ127_FALLBACK_20260723.json) |
| `O1C-0179` | 2026-07-23 03:32 | A rebound above the pinned K maximum should be sealed even while the full GREEN conjunction remains unmet | Header+r0..111 is 176,183 B / SHA `e3aa4348…`; block104..111 RP/RD/RW/K `1.431718/2.191418/0.384911/1.771297`, exact new K maximum and NOT_GREEN solely on RP | immutable zero-science predefined-event checkpoint | zero solver/process/command/ACK/selector action; 17/17 tests; commit `2763251` | Cooling did not freeze the mechanism: implication pressure and K rebound, while RP remains the sole missing component | [Capsule](scratch/o1c0179_o1c0166_seq111_kmax_event/O1C0179_O1C0166_SEQ111_KMAX_EVENT_20260723.json) |
| `O1C-0178` | 2026-07-23 03:21 | The current repository snapshot contains no omitted paid exact core within the frozen qualification contract | Exhaustive bounded replay closes 21 unique clauses: M245=9, M244=10, M242=1, M240=1; occurrences `41/3/8=52`; attic independently remains 85,504 / SHA `b806410c…`, zero new keys | `PROVEN_ZERO_SCIENCE_PAID_EXACT_CORE_INVENTORY_CLOSURE`; snapshot only | zero solver/Full-Round/reveal/page/process action; 15/15 tests; repaired capsule/generator pins; commit `594a1da` | Paid evidence is no longer hidden in the frozen snapshot; future artifacts remain outside this closure | [Capsule](scratch/o1c0178_paid_exact_core_inventory_closure/O1C0178_PAID_EXACT_CORE_INVENTORY_CLOSURE_20260723.json) |
| `O1C-0177` | 2026-07-23 03:14 | The fixed r95 fallback can characterize the live trajectory without inventing a negative routing gate | Header+r0..95 is 151,135 B / SHA `8d5d35e9…`; blocks72..79/80..87/88..95 have K `1.718909/1.706567/1.641923`, all NOT_GREEN | immutable zero-science fixed-fallback checkpoint | zero solver/process/command/ACK/selector action; 15/15 tests; commit `3a2607f` | Three cooling blocks preserve the prior r63 maximum but do not authorize a stop; continue to prospective events/r127 | [Capsule](scratch/o1c0177_o1c0166_seq95_fallback/O1C0177_O1C0166_SEQ95_FALLBACK_20260723.json) |
| `O1C-0176` | 2026-07-23 02:39 | The first newly possible adjacent-pair horizon can distinguish continued useful compounding from decision-release-only drift | One 113,671-byte `pread` pins header+r0..71 / SHA `069d2938…`; block56..63 RP/RD/RW/K `1.430917/2.140010/0.452014/1.749907`, block64..71 `1.289456/2.303230/0.455076/1.723343`; neither green | immutable zero-science descriptive checkpoint | zero solver/process/command/ACK/selector action; 11/11 tests plus independent review; commit `bc9dd2d` | RD closes, r63 nearly reaches K, then RP erosion causes first K decline; switch from rigid eight-receipt seals to event-driven observation with fallback r95 | [Capsule](scratch/o1c0176_o1c0166_seq71_checkpoint/O1C0176_O1C0166_SEQ71_CHECKPOINT_20260723.json) |
| `O1C-0175` | 2026-07-23 02:21 | The two next paid disjoint O1C-0166 blocks can be sealed together without duplicating the r47 checkpoint machinery | One 88,693-byte `pread` pins header+r0..55 / SHA `121ac637…`; blocks40..47 and48..55 have RP/RD/RW/K `1.466385/1.721578/0.599495/1.588866` and `1.454550/1.762381/0.483122/1.601084`; both non-green; six-block K path strictly monotone | immutable zero-science descriptive checkpoint | zero solver/process/command/ACK/selector action; 10/10 tests plus independent review; commit `21069f7` | Decision release and K continue strengthening, but RP/RD/K do not yet trigger; r63 is the next descriptive horizon and PID continues unchanged | [Capsule](scratch/o1c0175_o1c0166_seq55_checkpoint/O1C0175_O1C0166_SEQ55_CHECKPOINT_20260723.json) |
| `O1C-0174` | 2026-07-23 01:46 | The r39 prefix can localize O1C-0166 relative to successful and terminal-negative same-horizon references | One 63,703-byte `pread` pins header+r0..39 / SHA `dd220037…`; block32..39 RP/RD/RW/K `1.522065/1.427609/0.722116/1.474081`; candidate lies between both references on K/RP/RD | immutable zero-science descriptive checkpoint | zero solver/process/command/ACK/selector action; 11/11 tests and independent review | RP is already near the successful reference; RD remains the main component gap | [Capsule](scratch/o1c0174_o1c0166_seq39_checkpoint/O1C0174_O1C0166_SEQ39_CHECKPOINT_20260723.json) |
| `O1C-0173` | 2026-07-23 01:34 | The first post-candidate disjoint block can be sealed without depending on later live appends or controlling the process | One 51,202-byte `pread` pins header+r0..31 / SHA `13117cb4…`; block24..31 RP/RD/RW/K `1.502423/1.163594/0.875136/1.322199`; only RP and RW guards pass | immutable zero-science descriptive checkpoint | zero solver/process/command/ACK/selector action; 11/11 tests and independent review | First RP-threshold crossing is durable, but the full positive gate remains unmet and O1C-0166 continues unchanged | [Capsule](scratch/o1c0173_o1c0166_seq31_checkpoint/O1C0173_O1C0166_SEQ31_CHECKPOINT_20260723.json) |
| `O1C-0172` | 2026-07-23 01:25 | Current O1C-0171 attic accounting can rebase the unchanged live O1C-0166 target without reading or modifying live state | Independent 24-clause reconstruction proves 85,504 current keys; unchanged target 262,144, overlap 65,536, marginal 196,608, conditional union 282,112 / SHA `25ecda69…`. Launch 68,096/264,704 remains immutable provenance | `PROVEN_ZERO_SCIENCE_REPROJECTION`; no new exact clause/key/recovery claim | zero solver/process/live reads; 10/10 tests and independent review | Future status20 accounting is current without contaminating the running identity | [Capsule](scratch/o1c0172_live_m238_projection_rebase/O1C0172_LIVE_M238_PROJECTION_REBASE_20260723.json) |
| `O1C-0171` | 2026-07-23 01:11 | Six already-paid exact M244 live receipts omitted from the causal attic carry nonredundant complete-key exclusions | Exact literal union promotes `71,680→85,504`, `+13,824`; six sequential marginals `3,072/3,072/1,536/2,048/2,048/2,048`; full-key SHA `b806410c…`. O1C-0136 adaptive q248 is exactly subsumed `4,096/4,096/0` | `PROVEN` exact Full-Round domain exclusion | zero solver/science calls; 11/11 tests and independent review | Systematic inventory, not another expensive call, raises the cycle's paid-evidence gain to `+17,408`; current M238 projections must use 85,504 | [Capsule](scratch/o1c0171_live_m244_union_promotion/O1C0171_LIVE_M244_UNION_PROMOTION_20260723.json) |
| `O1C-0170` | 2026-07-23 01:04 | Two naturally terminal exact M244 clauses omitted from the 68,096-key attic have positive marginal coverage | Exact `2^19` enumeration promotes `68,096→71,680`: BYTE_FORWARD `+1,536`, P159 `+2,048`, disjoint | `PROVEN` exact Full-Round domain exclusion | zero solver/science calls; 24/24 tests and independent review | Natural completions are part of the exact attic even when their originating arms were not the active frontier | [Capsule](scratch/o1c0170_natural_m244_union_promotion/O1C0170_NATURAL_M244_UNION_PROMOTION_20260723.json) |
| `O1C-0169-CANDIDATE` | 2026-07-23 01:01 | The retrospective productive-compounding score can describe the first eligible O1C-0166 prefix without controlling it | Immutable r23 candidate is `NOT_GREEN_YET_INCONCLUSIVE`: block16..23 RP/RD/RW/K `1.419609/1.091556/0.806380/1.244822`; later read-only block24..31 rises to `1.502423/1.163594/0.875136/1.322199` | routing breadcrumb only; no causal/predictive claim | zero solver/science calls and zero process action | RP now crosses alone, but the predefined two-block gate remains unmet; continue the same PID | [Candidate](scratch/o1c0169_productive_compounding_score/O1C0169_O1C0166_PRODUCTIVE_COMPOUNDING_CANDIDATE.json) |
| `O1C-0106` | 2026-07-21 07:51 | Separating standalone score-certified ACTIVE clauses from general resolution-proof sidecars can preserve all 2,692 identities on a fresh executable page | Atomic zero-call publication succeeds. Page 21 / lineage 34 is `203+3+41=247` active clauses / 690,330 literals / 2,762,499 B, SHA `36091952…`; real v8/native-equivalent audit passes `247/247`, maximum UB `14.605986705470585 < tau` by `0.00019209242237749891`. All eleven rejected Page-20 resolvents remain logical sidecar evidence; registry/bank/receipt are unchanged | zero-call typed-memory/representation preparation only; no native/key/model/entropy-domain claim | zero calls/reads/reveals/refits; publish 664.25 s, 914,685,952 B max RSS, zero swaps; 20 tests in 633.39 s, 866,238,464 B max RSS, zero swaps | Type split is now a sealed executable-state contract. O1C-0107 binds this exact page, runs one gate/preflight and spends at most one fresh lineage-34 call | [Result](research/O1C0106_PAGE21_TYPE_SAFE_ROLLOVER_RESULT_20260721.md) · [Manifest](research/o1c106_page21_type_safe_rollover_seed_20260721/causal-rollover-preparation-manifest.json) · [Audit](research/o1c106_page21_type_safe_rollover_seed_20260721/page-21-v8-certification-audit.json) |
| `O1C-0105` | 2026-07-21 06:10 | The composed Page 20 can enter the unchanged flat score-threshold vault and continue the Full-256 exclusion stream | Sole intent burns Page 20, then adapter validation rejects before command construction. Exact census: emitted `192/192`, inherited derived `3/3`, new derived `41/52` pass; eleven pivot-223 resolvents are logically proved but not independently grouped-bound certified. No native result or science evidence | `PARENT_CENTERED_CONTINUATION_OPERATIONAL_TERMINAL`; clause-type boundary only, no key/model/clause-emission/entropy-domain claim | one consumed call / 128 requested; actual/billed null; 15.273985 s runner; native command absent; Page 20 burned | Flat vault conflated two proof types. O1C-0106 keeps all proof identities externally and activates a fresh `203+3+41` Page 21 only after real-page certification | [Result](research/O1C0105_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260721.json) · [Interpretation](research/O1C0105_PAGE20_TYPE_BOUNDARY_INTERPRETATION_20260721.md) · [Capsule](runs/20260721_060959_396348_O1C-0105_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0104` | 2026-07-21 05:34 | O1C-0103's native burst and exact proof closure can be retained losslessly while a 55-clause two-generation derived overlay strengthens fresh Page 20 with 265 slots | Zero-call rollover succeeds: native attic 2,603, separate old/new derived 5/84, append-only logical registry 2,692. Page 20 is 192 native + 3 old-derived + 52 new-derived =247 clauses, SHA `537f63c5…`; all 16 bundle files seal. It was unburned at publication and is now permanently burned by O1C-0105 | `PAGE20_CLOSURE_COMPOSED_CAUSAL_ROLLOVER_PREPARED`; representation/state only, no new native/key/model/entropy-domain claim | zero native preflight/solver/science/target/truth/reveal/refit calls; 9,605,074-byte bundle | H104 preparation achieved; its live outcome is operational-terminal/inconclusive. Never replay Page 19 or Page 20 | [Interpretation](research/O1C0104_PAGE20_CAUSAL_ROLLOVER_INTERPRETATION_20260721.md) · [Manifest](research/o1c104_page20_causal_rollover_seed_20260721/causal-rollover-preparation-manifest.json) |
| `O1C-0103` | 2026-07-21 03:39 | Composed Page 19 plus the complete 2,343-identity emitted/derived registry can continue the bounded parent-centered Full-256 exclusion trajectory | Sole call completes at `128/18/18`; 266 occurrences contain 265 unique clauses / 755,792 literals, all globally novel with zero prior-registry intersection. Bank evolves `a8e137b1…→c0db45c1…`; 25,283 ownership events retain 774 lifecycle rows and compact 24,509 nonclaims. Zero-call resolution adds 84 fixed-point clauses / 52 undominated | `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`; exact no-good and derived-logical gain, no key/model/CNF-entailment/entropy-domain claim | one call; native 0.722232 s / 372,883,456 B peak; runner 39.408475 s; Page 19 burned | H102 outcome supported at exact exclusion/closure-guided compounding level. O1C-0104 preserves 265 native + 84 derived on fresh Page 20; never replay Page 19 | [Result](research/O1C0103_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260721.json) · [Interpretation](research/O1C0103_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260721.md) · [Capsule](runs/20260721_033839_385873_O1C-0103_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0102` | 2026-07-21 03:11 | O1C-0101's 264 native emissions and five-node exact resolution closure can be retained in separate namespaces while the three-clause antichain strengthens a fresh Page 19 without losing 264-clause headroom | Zero-call preparation succeeds: emitted attic 2,338 unique / 2,347 occurrences, derived closure 5 / overlay 3, combined known registry 2,343. Page 19 is 248 clauses / 702,343 literals / 2,810,555 B, SHA `3857519d…`; bank and receipt remain exact | `PAGE19_CERTIFIED_RESOLUTION_OVERLAY_PREPARED`; certified logical/representation preparation only, no native-emission/key/model/entropy-domain claim | zero preflight/solver/science/intent/target/truth/reveal/refit calls; exact 13-file / 7,461,805 B bundle; Page 19 unburned | H102 preparation achieved. Bind O1C-0103 to all five derived known identities, including two nonresidents, then one gate/preflight/call | [Interpretation](research/O1C0102_PAGE19_CAUSAL_ROLLOVER_INTERPRETATION_20260721.md) · [Manifest](research/o1c102_page19_causal_rollover_seed_20260721/causal-rollover-preparation-manifest.json) |
| `O1C-0101` | 2026-07-21 01:45 | Exact owned-token lifecycle plus streamed nonclaim telemetry can remove O1C-0099's cap without changing Page-18 parent-centered science semantics | Sole call completes at `128/36/36`; 264/264 clauses / 766,686 literals are distinct and globally novel against 2,074 prior clauses. Bank evolves `8100bccf…→a8e137b1…`. 72,656 ownership events retain 774 lifecycle rows and compact 71,882 nonclaims; native status 0 | `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`; exact-clause and bounded-streaming production gain, no key/model/native-closure/entropy-domain claim | one call; native 0.757172 s / 368,689,152 B peak; runner 39.361120 s; Page 18 burned | H100 outcome supported. Post-result exact resolution finds a five-node fixed point / three-clause undominated antichain; O1C-0102 keeps emitted and derived evidence in separate namespaces on composed Page 19 | [Result](research/O1C0101_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260721.json) · [Interpretation](research/O1C0101_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260721.md) · [Capsule](runs/20260721_014426_614942_O1C-0101_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0099` | 2026-07-21 00:40 | The unchanged Page-17 operator can continue exact-exclusion compounding from the 2,074-clause attic | One call is consumed after intent, then native v28 hits the fixed 65,536 decision-ownership event cap and exits 1 with empty stdout. Requested conflicts 128; actual/billed null; no native result or state update. O1C-0097 already used 47,005 rows, 46,231 of them non-claiming foreign assignments | `PARENT_CENTERED_CONTINUATION_OPERATIONAL_TERMINAL`; instrumentation only, neither science negative nor gain | one call; native failure 19.822776 s; runner 19.885273 s; peak watched RSS 360,120,320 B; Page 17 burned | H097 remains scientifically inconclusive. Import no output; O1C-0100 reprojects unchanged certified state to Page 18 and O1C-0101 replaces row telemetry with bounded lifecycle plus streamed nonclaim digest | [Result](research/O1C0099_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0099_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260721.md) · [Capsule](runs/20260721_004001_986566_O1C-0099_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0100` | 2026-07-21 01:28 | The certified O1C-0098 state can cross O1C-0099's telemetry-only terminal without importing partial output and retain exact successor capacity on a fresh lineage | Zero-call byte-exact regeneration and reprojection succeeds. Attic remains 19 chunks / 2,074 unique / 2,083 occurrences; bank `8100bccf…` and receipt `050551fc…` unchanged. Page 18 is 249 clauses / 669,910 literals / 2,680,827 B, SHA `5d89bbe0…`, with all 65 prior debt admitted, zero residual debt and 263 clause slots | `PAGE18_TELEMETRY_RECOVERY_PREPARED`; bounded representation/state enabling only, no new cryptanalytic clause/key/model/closure/entropy-domain gain | zero preflight/solver/science/intent/target/truth/reveal/refit calls; exact 10-file / 3,658,593 B bundle; Page 18 / lineage 31 unburned | H100 preparation achieved. Finish the versioned bounded-telemetry producer→consumer path, then one focused gate, zero-call preflight and sole Page-18 call | [Interpretation](research/O1C0100_PAGE18_TELEMETRY_RECOVERY_INTERPRETATION_20260721.md) · [Manifest](research/o1c100_page18_telemetry_recovery_seed_20260721/telemetry-recovery-preparation-manifest.json) |
| `O1C-0098` | 2026-07-20 23:38 | O1C-0097's complete harvest and evolved bank can enter a fresh bounded Page 17 while retaining forward capacity for a duplicate-free 263-clause successor | Zero-call ingestion appends all 263 occurrences as 262 unique clauses. Attic reaches 19 chunks / 2,074 unique / 2,083 occurrences / 9 duplicates / 14 relations / 2,063 undominated. Page 17 is 249 clauses / 693,183 literals / 2,773,919 B with 263 clause slots; 197 newest clauses resident / 65 explicit nonresidents; bank/receipt exact | `CAUSAL_ATTIC_PAGE17_ROLLOVER_PREPARED`; enabling representation/state gain only, no new science/key/model/closure/entropy-domain claim | zero solver/preflight/intent/target/truth/reveal/refit; 7 tests in 440.44 s; 10-file 6,720,938 B bundle | H097 preparation half achieved. O1C-0099 later burns Page 17 at a telemetry cap without a science payload; the certified attic/bank remain exact | [Interpretation](research/O1C0098_PAGE17_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md) · [Manifest](research/o1c98_page17_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json) |
| `O1C-0097` | 2026-07-20 22:47 | Fresh Page 16 plus the exact producer→consumer repair can persist a science-bearing continuation result from the unchanged operator | The sole call completes at `128/21/21`; 255 actions make 33,243 probes. Its 263 occurrences comprise 262 unique globally novel clauses; sole duplicate indices 6/7 are identical. Bank evolves `97a325c9…→8100bccf…`; all witnesses are strict `U<tau` | `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`; exact-clause science gain only, no key/model/closure/entropy-domain claim | one call; 533 decisions / 2,835,645 propagations; native 0.771569 s wall / 1.501722 s CPU / 378,994,688 B peak; runner 41.114287 s | H096 supported. Exact rollover predicts attic 2,074 unique / 2,083 occurrences / 9 duplicates; O1C-0098 uses active limit 249 so a duplicate-free 263-clause successor still fits exactly, with no scientific-operator pivot | [Result](research/O1C0097_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0097_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_224639_665221_O1C-0097_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0096` | 2026-07-20 22:35 | The unchanged certified state can recover from O1C-0095 without importing discarded output and expose fresh Page 16 with the same 261-slot envelope | Zero-call projection seals Page 16 at 251 clauses / 707,566 literals / 2,831,459 B and admits all 167 prior never-resident-undominated clauses; residual debt becomes zero. Attic 18/1,812/1,820/14/1,801 and bank/receipt remain exact | Zero-call transport/residency preparation; enabling gain only, no new science/key/clause/entropy-domain claim | zero solver/preflight/intent/target/truth calls; 8 tests in 0.38 s; 10-file 3,682,821 B bundle | H096 preparation half achieved. O1C-0097 later consumes Page 16 through the repaired contract and adds 262 globally novel clauses; the 263 occurrences contain one duplicate pair, and the closed audit fixes the exact Page-17 rollover payload | [Interpretation](research/O1C0096_PAGE16_TRANSPORT_RECOVERY_INTERPRETATION_20260720.md) · [Manifest](research/o1c96_page16_transport_recovery_seed_20260720/transport-recovery-preparation-manifest.json) |
| `O1C-0095` | 2026-07-20 22:01 | Fresh Page 15 can continue exact-exclusion compounding from the 1,812-clause attic and `97a325c9…` bank | Native v26 runs to completion and returns code-0 parsed JSON, but adapter v29 rejects the exact `priority_seed` field set before stdout/result persistence because `_SEED_FIELDS` omits `source_priority_state_receipt_sha256` and `source_priority_state_receipt_bytes`; actual/billed conflicts null | `PARENT_CENTERED_CONTINUATION_OPERATIONAL_TERMINAL`; transport only, neither cryptanalytic negative nor gain | one call; 128 requested; 21.109976 s wall; Page 15 / lineage 28 burned | The 65/65 tests exercised producer and consumer separately, not actual composition. O1C-0096 later seals fresh Page 16 from unchanged state; O1C-0097 owns the exact composition regression and one fresh call. Never retry Page 15 | [Result](research/O1C0095_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0095_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_220052_433697_O1C-0095_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0094` | 2026-07-20 21:40 | The O1C-0092 repetition family admits a lossless bounded nine-axis representation | All 261 clauses and all 261 witness identities reconstruct exactly; aggregate remains `dad38833…`. Packed retained quotient is 18,034 B with maximum 29,766 B streaming decoder; conservative literal entries shrink `756,414→47,514` (`15.9198x`) | `LOSSLESS_NINE_AXIS_COMPRESSION_QUOTIENT`; bounded representation gain only, zero key/logical substitution/entropy-domain claim | zero solver/preflight/target/truth/reveal calls; 10 tests in 3.85 s; result/capsule fully sealed | H095 supported. Nine trivial self-axes plus 109 real mappings exist, but the cheap 218-polarity score-bound screen certifies none; keep the quotient, do not spend a Page on relation proof | [Result](research/O1C0094_PAGE14_NINE_AXIS_QUOTIENT_RESULT_20260720.json) · [Interpretation](research/O1C0094_PAGE14_NINE_AXIS_QUOTIENT_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_214029_O1C-0094_page14-nine-axis-quotient-zero-call-v1/RUN.md) |
| `O1C-0093` | 2026-07-20 21:38 | The complete 261-clause O1C-0092 burst can be preserved while one further slot creates bounded Page 15 with matching headroom | Zero-call ingestion adds all 261 unique occurrences; attic reaches 1,812 unique / 1,820 occurrences / 14 relations / 1,801 undominated. Page 15 is 251 clauses / 710,463 literals / 2,843,047 B with 160 new clauses resident, 101 explicit nonresidents and exact 261-clause headroom; `97a325c9…` bank / `1c69bb32…` receipt match | `CAUSAL_ATTIC_PAGE15_ROLLOVER_PREPARED`; enabling/mechanism only, no new science/key/entropy/domain claim | zero native/science/target/truth/reveal calls; one focused 10-case reconstruction gate; 10/10 bundle seals verified | H094 preparation half achieved. O1C-0095 later burns lineage 28 at adapter transport without a retained science payload; unchanged state now advances only through fresh Page 16 under H096 | [Interpretation](research/O1C0093_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md) · [Manifest](research/o1c93_page15_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json) |
| `O1C-0092` | 2026-07-20 20:58 | Fresh Page 14 can continue exact-exclusion compounding from the complete 1,551-clause attic and evolved `715bfbc2…` bank | The sole Page-14 / lineage-27 call completes at `128/10/10`; 255 failure-first actions make 33,398 exact probes and fully emit 261 trail-UB clauses / 756,414 literals. All clause/witness identities are distinct and globally novel; independent attic intersection is zero. Witness UBs are `11.553303084092308..14.038279700095462 < tau`; bank evolves to `97a325c9…` | `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`; exact-clause science gain only. `actual_certified_prunes=0`; key/model/closure/entropy-domain gain no | one call; 10 conflicts, 521 decisions, 2,074,835 propagations; 0.701334 s native wall / 1.472248 s CPU; 377,815,040 B native peak; 42.482507 s runner wall | H093 supported. `252+261=513` is again one above cap; five-burst audit selects unchanged Page 15 at active limit 251. Parallel nine-axis quotient compresses representation but claims no key consequence | [Result](research/O1C0092_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0092_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_205659_306771_O1C-0092_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0091` | 2026-07-20 20:34 | The complete 260-clause O1C-0090 burst can be preserved while one further live-slot sacrifice creates bounded Page 14 with matching headroom | Zero-call ingestion adds all 260 occurrences; attic reaches 1,551 unique / 1,559 occurrences / 13 relations / 1,541 undominated. Page 14 is 252 clauses / 704,145 literals / 2,817,779 B with 190 new clauses resident, 70 explicit nonresidents and exact 260-clause headroom; `715bfbc2…` bank / `4e13df32…` receipt match | `CAUSAL_ATTIC_PAGE14_ROLLOVER_PREPARED`; enabling/mechanism only, no new science/key/entropy/domain claim | zero native/science/target/truth/reveal calls; focused 10-case gate; 9/9 payload seals plus manifest independently verified | H093 preparation half achieved. Three new strict subsumption pairs increase roots `5→8`; the four-burst audit selects one unchanged lineage-27 call after v25/v28/runner seals | [Interpretation](research/O1C0091_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md) · [Manifest](research/o1c91_page14_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json) |
| `O1C-0090` | 2026-07-20 19:57 | Fresh Page 13 can continue exact-exclusion compounding from the complete 1,291-clause attic and evolved `0203de9f…` bank | The sole Page-13 / lineage-26 call completes at `128/46/46`; 255 failure-first actions make 33,890 exact probes and fully emit 260 trail-UB clauses / 743,794 literals. All 260 clause/witness identities are distinct and globally novel; independent attic intersection is zero. Witness UBs are `13.057051120644449..14.605986705470585 < tau`; bank evolves to `715bfbc2…` | `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`; science gain yes for exact clause novelty. `actual_certified_prunes=0`; key/model/closure/entropy-domain gain no | one call; 46 conflicts, 540 decisions, 1,369,570 propagations; 0.661900 s native wall / 1.418933 s CPU; 381,517,824 B native peak; 41.3517715 s runner wall | H092 supported. `253+260=513` is again exactly one above the active cap; burn Page 13 and roll all clauses + `715bfbc2…` bank into Page 14 at active limit 252 under H093 | [Result](research/O1C0090_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0090_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_195618_030937_O1C-0090_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0089` | 2026-07-20 19:27 | The complete 259-clause O1C-0088 burst can be preserved while an exact one-slot residency sacrifice creates fresh bounded Page 13 with matching headroom | Zero-call ingestion adds all 259 as unique occurrences; attic reaches 1,291 unique / 1,299 occurrences / 1,284 undominated. Page 13 is 253 clauses / 711,355 literals / 2,846,623 B with 205 new clauses resident, 54 explicit nonresidents retained in attic and 259-clause headroom; `0203de9f…` bank / `9ecec7df…` receipt match | `CAUSAL_ATTIC_PAGE13_ROLLOVER_PREPARED`; enabling/mechanism only, no new science/key/entropy/domain claim | zero native/science/target/truth/reveal calls; focused 9-case gate only | H092 preparation half achieved. Cross-burst audit selects the unchanged one-shot operator for exactly one fresh lineage-26 call after focused Page-13 seals; diversity-residency pivot only if global novelty is zero | [Interpretation](research/O1C0089_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md) · [Manifest](research/o1c89_page13_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json) |
| `O1C-0088` | 2026-07-20 19:01 | Fresh Page 12 can continue exact-exclusion compounding from the complete 1,032-clause attic and refreshed `658fd285…` bank | The sole Page-12 / lineage-25 call completes at `128/55/55`; 255 failure-first actions make 33,413 exact probes and fully emit 259 trail-UB clauses / 744,973 literals. All 259 are distinct and globally novel; independent attic intersection is zero. Witness UBs are `13.374795503825057..14.605893028674872 < tau`; bank evolves to `0203de9f…` | `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`; science gain yes for exact clause novelty. `actual_certified_prunes=0`; key/model/closure/entropy-domain gain no | one call; 55 conflicts, 570 decisions, 2,598,280 propagations; 0.792959 s native wall / 1.544974 s CPU; 369,213,440 B native peak; 41.791541 s runner wall | H091 supported. The complete harvest archives, while `254+259=513` is exactly one above the active cap; burn Page 12 and roll all clauses + `0203de9f…` bank into Page 13 at active limit 253 under H092 | [Result](research/O1C0088_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0088_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_190040_615684_O1C-0088_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0087` | 2026-07-20 18:39 | The complete 202-clause O1C-0086 burst can be preserved while a fresh bounded Page 12 keeps every new exclusion resident and carries the refreshed live bank | Zero-call ingestion adds all 202 as unique occurrences; attic reaches 1,032 unique / 1,040 occurrences / 1,025 undominated. Page 12 is 254 clauses / 681,054 literals / 2,725,423 B with all 202 as new debt and 258-clause headroom; `658fd285…` bank and `e5ffda54…` receipt match | `CAUSAL_ATTIC_PAGE12_ROLLOVER_PREPARED`; enabling/mechanism only, no new science/key/entropy/domain claim | zero native/science/target/truth/reveal calls; focused 9-case gate only | H091 preparation half achieved. Bind the unchanged one-shot operator to Page 12, preserve conservation checks, then at most one fresh lineage-25 call; no replay/rearm/cap change | [Interpretation](research/O1C0087_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md) · [Manifest](research/o1c87_page12_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json) |
| `O1C-0086` | 2026-07-20 18:12 | Fresh Page 11 can compound the 23-clause Page-10 gain and evolved `2c0c4ccb…` live bank without cap growth or replay | The sole Page-11 / lineage-24 call completes at `128/131/131`; 255 failure-first actions make 100,038 exact probes and fully emit 202 trail-UB clauses / 546,864 literals. All 202 are distinct and globally novel against 830 attic clauses; independent hash-set intersection is zero. Witness UBs are `8.269907850393242..14.604191886555723 < tau`; next vault available; bank evolves to `658fd285…` | `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`; science gain yes for exact clause novelty. `actual_certified_prunes=0`; key/model/closure/entropy-domain gain no | one call; 131 conflicts, 1,009 decisions, 2,617,401 propagations; 1.566374 s native wall / 2.329425 s CPU; 399,785,984 B native peak; 38.477707 s runner wall | H090 supported with an 8.78x clause-yield jump over O1C-0085. Burn Page 11 and roll all 202 clauses + `658fd285…` bank into fresh Page 12 under H091 | [Result](research/O1C0086_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0086_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_181212_319263_O1C-0086_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0085` | 2026-07-20 17:04 | Fresh Page 10 can continue the 807-clause attic and live `05b8acf3…` bank once launchability is sealed separately from build identity | Normal Darwin build and exact-byte help smoke pass; the sole Page-10 / lineage-23 call completes at `128/128/128`, fully emitting 23 trail-UB clauses / 67,130 literals, all active-page new and globally novel. Minimum UB `13.63202340517244 < tau`; next vault available; bank evolves to `2c0c4ccb…` | `PARENT_CENTERED_CONTINUATION_NOVEL_CLAUSE_GAIN`; science gain yes for exact clause novelty. `actual_certified_prunes=0` is the separate action-crossing count; key/model/closure/entropy-domain gain no | one call; 430 decisions, 5,389,742 propagations; 1.398980 s native wall / 2.130116 s CPU; 358,400,000 B native peak; 24.141075 s runner wall | H089 supported. Focused pre-burn checks caught a wrong `_seed_` adapter path before intent; corrected direct call followed. Burn Page 10 and roll all 23 clauses + `2c0c4ccb…` bank into fresh Page 11 under H090 | [Result](research/O1C0085_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0085_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_170426_298664_O1C-0085_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0084` | 2026-07-20 16:26 | The sealed Page-9 projection and live continuation bank can compound O1C-0082's exclusion gain | Persisted intent burns Page 9 / lineage 22; the sole process call is rejected by `dyld` for missing `LC_UUID` before native `main` because the binary used `-Wl,-no_uuid`. No native JSON, solver construction, science telemetry or state update; actual/billed conflicts null | `PARENT_CENTERED_CONTINUATION_OPERATIONAL_TERMINAL`; operational build-transport failure only, cryptanalytic proposition untested | one process call consumed; 128 requested, actual/billed null; 19.430220 s runner wall / 18.909330 s CPU | Never retry Page 9. Derive fresh Page 10 from unchanged 807-clause attic + `05b8acf3…` bank; build once with normal UUID, seal dynamic hash before intent, require `--help` smoke | [Result](research/O1C0084_APPLE8_PARENT_CENTERED_CONTINUATION_RESULT_20260720.json) · [Interpretation](research/O1C0084_APPLE8_PARENT_CENTERED_CONTINUATION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_162606_777761_O1C-0084_apple8-parent-centered-continuation-v1/RUN.md) |
| `O1C-0083` | 2026-07-20 15:31 | The complete O1C-0082 exclusion burst can be retained in the causal attic while bounded Page 9 preserves headroom for compounding | Zero-call ingestion adds 257 new unique occurrences; attic reaches 13 chunks / 807 unique / 815 occurrences / 9 relations / 801 undominated. Fresh Page 9 is 255 clauses / 721,187 literals / 2,885,959 B (`4+43+208`), SHA `8c3b8cc3…`, with 257-clause headroom; evolved 24,576 B bank validates against its receipt | `CAUSAL_ATTIC_PAGE9_ROLLOVER_PREPARED`; enabling/mechanism gain only, no new cryptanalytic/key/entropy/domain gain | zero calls; preflight 66.35 s real / 65.72 s user / 0.35 s sys; 371,752,960 B max RSS; 0 swaps/block I/O | Rollover remains sealed. O1C-0084 later burns Page 9 at the loader without state update; derive fresh Page 10 from the unchanged attic/bank | [Result](research/O1C0083_APPLE8_CAUSAL_ROLLOVER_RESULT_20260720.json) · [Interpretation](research/O1C0083_APPLE8_CAUSAL_ROLLOVER_INTERPRETATION_20260720.md) · [Manifest](research/o1c83_causal_rollover_seed_20260720/causal-rollover-preparation-manifest.json) |
| `O1C-0082` | 2026-07-20 14:30 | The target-free parent-centered differential state can choose live failure-first actions that expose exact score-threshold exclusions | Fresh Page 8 / lineage 21 returns 255/255 confirmed one-shot actions across all score-observed key coordinates, 33,106 probes / 66,212 child bounds and 257 trail-threshold prunes. All 257 emitted clauses are active-page and global-attic novel (`743,129` literals); minimum UB `13.019691682287633 < tau`. The 513th combined clause triggers the sealed 512-clause capacity stop | `PARENT_CENTERED_NOVEL_CLAUSE_GAIN`; science gain yes, operational activation yes; key/model/closure/certified one-bit crossing/entropy-domain gain no | one call; 9/128 conflicts, 512 decisions, 3,209,096 propagations; 0.778217 s native wall; 320,897,024 B native peak; 43.436453 s runner wall | The living 28,672 B priority field converts the prior offline signal into a large exact exclusion harvest. Preserve all clauses in the causal attic and roll to bounded Page 9; no Page-8 retry | [Result](research/O1C0082_APPLE8_PARENT_CENTERED_RESULT_20260720.json) · [Interpretation](research/O1C0082_APPLE8_PARENT_CENTERED_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_143008_461948_O1C-0082_apple8-parent-centered-v1/RUN.md) |
| `O1C-0081` | 2026-07-20 13:02 | Exact child-bound differentials retain coordinate-conditioned structure after parent common mode is removed | On the exact retained 16,384-event / 74-parent prefix, raw positive is 15,601 (95.2209%); median centering yields 8,172 positive / 8,172 negative / 40 zero. With frozen persistence >=37 parents, var185 scores 91.7528 at stability 1.0; within-parent permuted max is 3.0907/correlation -0.0284, temporal correlation 0.8538/sign agreement 81.11% | `TARGET_FREE_BOUND_DIFFERENTIAL_MECHANISM_CENSUS`; query-priority mechanism evidence yes, belief/key-bit/science/recovery claims no | zero solver/target/truth/reveal/refit/MPS/GPU; 0.23 s verification; 169,885,696 B max RSS; packed live state 28,672 B | Build one live parent-centered failure-first proof-mining reader; use residual magnitude for coordinate priority and current lower-UB sign only as action objective, never key belief | [JSON](research/O1C0081_BOUND_DIFFERENTIAL_CENSUS_20260720.json) · [Report](research/O1C0081_BOUND_DIFFERENTIAL_CENSUS_20260720.md) · [Capsule](runs/20260720_130241_O1C-0081_bound-differential-census-v1/RUN.md) |
| `O1C-0080` | 2026-07-20 12:46 | Exact same-parent evaluation of every eligible key bit can expose an asymmetric threshold crossing or two-child closure hidden by whole-trail steering | Fresh Page 7 / lineage 20 returns exact `128/128/128`; 1,587 parents, 285,725 probes, 571,450 child UBs, all `NEITHER_PRUNABLE`; minimum witness variable 115 has `U0/U1=19.10564473318062/18.464862193097684`, still `3.8586833952047215` above tau; 0 interventions/prunes/clauses/models/key | `BOUND_PROBE_OPERATION_ONLY`; exact probe operation yes, crossing activation no, science gain no | one call; 48.718023834 s total; 6.803373 s native wall; 7.618434 s native CPU; 467,042,304 B native peak; 582,172,672 B runner peak; 14,998,858 B persistent | Close hard one-bit crossing and depth-2 rescue. The retained recorded prefix exposes a common-mode-biased signed child differential; measure centered O(256) residual streaming before any fresh Page-8 operator | [Result](research/O1C0080_APPLE8_BOUND_CROSSING_RESULT_20260720.json) · [Interpretation](research/O1C0080_APPLE8_BOUND_CROSSING_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_124516_O1C-0080_apple8-bound-crossing-v1/RUN.md) |
| `O1C-0079` | 2026-07-20 08:57 | Explicit decision-instance ownership lets the unchanged 11-row prefix compose safely and measurably | Page 6 / lineage 19 returns `128/128/128`; proposals=bindings=releases `549`, confirmed `547`, unobserved `2`, live/omitted `0`; tokens 75/110 retire `-108/-112` before later `+108/+112` are foreign token 0; prefix `11` consumed / `9` bound-released / `2` preassigned falsifying / `0` rescue skips; minimum UB `18.742222666780805`, 0 prunes/clauses/models/key | Corrected `DECISION_OWNERSHIP_QUALIFIED_PREFIX_MECHANISM_ONLY`; operational yes, qualified prefix yes, science no. Raw no-activation label is preserved and corrected by zero-call erratum | one call; 40.11452975 s runner; 176,794 us native wall; 994,976 us native CPU; 390,922,240 B native peak; 330,285,056 B runner peak; 80.96 s complete command; 0 swaps | Stop prefix activation without science gain. Never replay Page 6/lineage 19; next design is exact same-parent one-bit bound crossing on provisional Page 7 | [Raw result](research/O1C0079_APPLE8_DECISION_OWNERSHIP_RESULT_20260720.json) · [Erratum](research/O1C0079_APPLE8_DECISION_OWNERSHIP_ZERO_CALL_ERRATUM_20260720.json) · [Interpretation](research/O1C0079_APPLE8_DECISION_OWNERSHIP_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_085738_O1C-0079_apple8-decision-ownership-v1/RUN.md) |
| `O1C-0078` | 2026-07-20 06:55 | The complete 11-row falsifying prefix can preempt propagation before the inherited reader | Local 0/lineage 18 consumes Page 5 and requests 128 conflicts; exact throw path proves all 11 rows consumed and parent handoff reached, then `backtrack-release guided assignment sign differs`; actual/billed unknown/`null`, stdout empty, no native result or activation/trace/bound telemetry | `RESCUE_PREFIX_PREEMPTION_OPERATIONAL_TERMINAL`; neither scientific negative nor gain | one call; 31.2118055 s runner; 29.3178874 s native failure; 404,815,872 B native/watchdog peak; 381,730,816 B runner peak; 12,137,843 B persistent | Strongest inference: proposal history is not current assignment ownership. Burn Page 5; synthesize an explicit ownership arbiter, then use fresh Page 6 / lineage 19 without importing output | [Result](research/O1C0078_APPLE8_RESCUE_PREFIX_PREEMPTION_RESULT_20260720.json) · [Interpretation](research/O1C0078_APPLE8_RESCUE_PREFIX_PREEMPTION_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_065505_O1C-0078_apple8-rescue-prefix-preemption-v1/RUN.md) |
| `O1C-0077` | 2026-07-20 02:55 | Staging the two ranked rescue originals as falsifying before propagation redirects the nearest-clause trajectory | Four exact events at callbacks 225/227/574/576; trace `f64441a2…→706ad4fa…`; decisions `2,288→884`, propagations `2,890,144→4,754,555`, minimum UB `14.67138759145431→14.656823218163392`; 0 prunes/emissions/novel/model | `RESIDUAL_POLARITY_STAGING_MECHANISM_ONLY`; activation yes, science gain no | one call; 48.235246 s runner; 0.838922 s native wall; 423,968,768 B native peak; 15,291,549 B persistent | Close the two-row operator without retry; preempt the complete sealed 11-row rescue set once on fresh Page 5 | [Result](research/O1C0077_APPLE8_RESIDUAL_POLARITY_STAGING_RESULT_20260720.json) · [Interpretation](research/O1C0077_APPLE8_RESIDUAL_POLARITY_STAGING_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_025550_O1C-0077_apple8-residual-polarity-staging-v1/RUN.md) |
| `O1C-0076` | 2026-07-20 01:36 | A parent-zero-only falsify/release-contrast wrapper over union clause 526's 29 residuals activates the nearest resident boundary | Local 0/lineage 16 bills 128 conflicts; first parent zero is callback 256, when all 29 rows are assigned. Cursor consumes 18 falsifying-sign and 11 rescue-sign skips; 0 substitutions/releases/contrasts, unchanged trace `f64441a2…`, 2,288 decisions, 2,890,144 propagations, minimum UB 14.67138759145431, 0 prunes/emissions/model | `CAUSAL_FRONTIER_NO_ACTIVATION_NO_GAIN`; negative activation and science result | one call; 47.790948 s elapsed; 0.566478 s native wall; 408,944,640 B native peak; 15,055,265 B persistent | Close lineage 16; stage the two ranked rescue originals as falsifying on fresh Page 4, with the sealed 11-row preemptor next only if needed | [Result](research/O1C0076_APPLE8_CAUSAL_FRONTIER_RESULT_20260720.json) · [Interpretation](research/O1C0076_APPLE8_CAUSAL_FRONTIER_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_013632_O1C-0076_apple8-causal-frontier-v1/RUN.md) |
| `O1C-0075` | 2026-07-20 00:27 | A target-free nonrepeating K256 residency pager can escape O1C-0074's fixed point by exposing every undominated attic clause without enlarging live state | Local `0..1` / lineage `14..15` each bill exactly 128 conflicts. Input pages `82b1512a…` / `db3acd5e…` are distinct and, with the inherited projection, cover `545/545` undominated clauses with debt 0. Both reproduce trace `f64441a2…`, 2,288 decisions, 2,890,144 propagations, minimum/root UB `14.67138759145431/262.68644197084643` and 0 prunes/emissions/model, exactly matching O1C-0074 episodes 2/3. Attic remains 550 clauses / 558 occurrences / 8 duplicates | `CAUSAL_RESIDENCY_STREAM_NO_NOVEL_GAIN`; bounded pager and full-coverage ledger succeed, but pure rotation is a scientific null, not recovery/entropy/UNSAT/exhaustion | two calls; 256/256 conflicts; 93.295922 s elapsed; 482,541,568 B runner peak; 20,788,748 B persistent; zero truth/reveal/MPS/GPU | Close residency resweep; activate the target-free nearest resident 29-literal causal frontier under one frozen falsify/release-contrast reader | [Result](research/O1C0075_APPLE8_CAUSAL_RESIDENCY_STREAM_RESULT_20260720.json) · [Interpretation](research/O1C0075_APPLE8_CAUSAL_RESIDENCY_STREAM_INTERPRETATION_20260720.md) · [Capsule](runs/20260720_002724_O1C-0075_apple8-causal-residency-stream-v1/RUN.md) |
| `O1C-0074` | 2026-07-19 23:18 | A complete immutable causal attic plus deterministic K256 live projection turns archive overflow and recurrence into bounded cross-episode evidence compounding | Four local `0..3` / lineage `10..13` calls each bill exactly 128 conflicts. Episode 0 emits six global duplicates at indices `202..207`, raises duplicate occurrences `2→8` and changes active SHA `fb7528bf…→ccfad8b3…`; episode 1 emits 37 globally novel clauses at indices `513..549` and changes active SHA to `78696f2b…`; episodes 2/3 are bit-identical with minimum UB `14.67138759145431`, zero emissions and unchanged active state. Complete attic `513→550` clauses / `1,397,774→1,488,224` literals / `515→558` occurrences; live state always 256; no model/key | `CAUSAL_ATTIC_STREAM_NOVEL_CLAUSE_GAIN`; exact recurrence changes bounded attention and precedes durable novel exclusions, not recovery/entropy/UNSAT/exhaustion | four calls; 512/512 conflicts; 204.957842 s elapsed; 504,233,984 B runner peak; 30,567,197 B persistent; zero truth/reveal/MPS/GPU | Static final projection saturates exactly; freeze a nonrepeating bounded O1C-0075 residency/attention rule target-free, with no replay or sweep | [Result](research/O1C0074_APPLE8_CAUSAL_ATTIC_STREAM_RESULT_20260719.json) · [Interpretation](research/O1C0074_APPLE8_CAUSAL_ATTIC_STREAM_INTERPRETATION_20260719.md) · [Capsule](runs/20260719_231823_O1C-0074_apple8-causal-attic-stream-v1/RUN.md) |
| `O1C-0073` | 2026-07-19 21:56 | Once O1C-0072's original rank is exhausted, each genuinely released coordinate's hard opposite exposes a distinct exact threshold-exclusion population without same-sign reassertion | Local 0/lineage 9 requests/actual/bills `512/179/179`; all `255` originals and `255` contrasts returned, two assigned contrasts deferred then retained, `0` same-signed redecisions, `0` phase calls. `313` eligible clauses / `803,144` literals contain `311` novel / `798,046` literals and two duplicates. Imported `202` + novel `311` = `513`, one above the 512-clause archive cap; final archived vault remains 202 clauses. Decisions `6,250`, propagations `3,278,941`, minimum/root UB `13.16709627777236/262.68644197084643`; no model/key | `EPISODIC_VAULT_CAPACITY_TERMINAL`; fail-closed operational capacity stop after positive exact-clause evidence, not persisted gain/recovery/entropy/UNSAT/exhaustion | one call; 40.378152 s elapsed; 0.754070 s native wall; 431,915,008 B native peak; 352,075,776 B runner peak; zero reveal/MPS/GPU | Split complete long-lived causal attic from bounded active solver residency; derive utility/diversity/headroom target-free before O1C-0074 | [Result](research/O1C0073_APPLE8_VAULT_RELEASE_CONTRAST_RESULT_20260719.json) · [Capsule](runs/20260719_215617_O1C-0073_apple8-vault-release-contrast-v1/RUN.md) |
| `O1C-0072` | 2026-07-19 20:44 | Frozen confidence order becomes computationally useful when each literal is consumed once and permanently delegated after backtrack | Local 0/lineage 8 requests/observes/bills `512/512/512`; callback `1,155` calls / `255` nonzero / `900` zero, `255` once-returns / `255` guided releases / `0` redecisions / first fallback 256; 0 clauses/model, unchanged 202-clause vault. Versus O1C-0071 decisions `763→1,155`, propagations `91,260,183→5,763,035` (`-85,497,148`, `15.8354379246x`, `-93.6850%`), minimum UB `19.297551436176224→19.57599384995442` | `EPISODIC_VAULT_BACKTRACK_RELEASE_MECHANISM_WORK_GAIN_NO_RECOVERY`; furnace removal and bounded causal release validated, not recovery/entropy | one call; 23.258629542 s elapsed; 1.193428 s native wall; 395,214,848 B native peak; 286,539,776 B runner peak; zero reveal/MPS/GPU | Preserve release primitive; derive the highest-ROI new O1C-0073 evidence/causal mechanism, with no O1C-0072 retry/replay/sweep | [Result](research/O1C0072_APPLE8_VAULT_BACKTRACK_RELEASE_RESULT_20260719.json) · [Capsule](runs/20260719_204421_O1C-0072_apple8-vault-backtrack-release-v1/RUN.md) |
| `O1C-0071` | 2026-07-19 19:27 | Frozen vault vote strength and singleton grouped-gap become gainful when their rank controls `cb_decide` order and vote sign | Local 0/lineage 7 requests/bills `512/513`, status 0, no phase; callback `763` calls / `499` nonzero / `264` zero / `255` unique / `244` redecisions / first fallback 256; 0 clauses/model, unchanged 202-clause vault. Versus O1C-0070 decisions `2,297→763` (-66.78%), propagations `1,169,826→91,260,183` (78.01x), minimum UB `18.846601115977638→19.297551436176224`, wall `0.316808→14.818087 s`; tail ranks 249..255 add `1/3/7/15/31/62/125` redecisions while ranks 1..248 form a callback-visible stable prefix and are never returned twice | `EPISODIC_VAULT_ACTIVE_RANKED_DECISION_NO_GAIN`; strong order control, but static same-sign reassertion is a propagation furnace without frontier gain | one call; 36.940193167 s elapsed; 14.818087 s native wall; 405,553,152 B native peak; 283,738,112 B runner peak; zero reveal/MPS/GPU | Close O1C-0071 rerun/sweep; precommit one-shot backtrack release so every ranked bit is injected once then delegated after backtrack | [Result](research/O1C0071_APPLE8_VAULT_RANKED_DECISION_RESULT_20260719.json) · [Tail analysis](research/O1C0071_RANKED_DECISION_TAIL_CASCADE_ANALYSIS_20260719.json) |
| `O1C-0070` | 2026-07-19 18:10 | The exact 190-clause cut-majority field makes stored vault evidence gainful when applied as per-variable decision polarity | Local 0/lineage 6 requests/actual/bills `512/514/514`; `139/116/1` field with 255 phase calls; 0 emitted/novel/duplicate; unchanged 202 clauses/599,728 literals/2,399,911 B. Decisions `2,297`, propagations `1,169,826`, minimum/root UB `18.846601115977638/262.68644197084643`; trace `5c5fb773…` differs from O1C-0069; no model/key/truth | `EPISODIC_VAULT_ACTIVE_PHASE_READER_NO_GAIN`; active-not-inert, but phase-only gain gate fails | one call; 16.315104458 s elapsed; 0.316808 s native wall; 406,568,960 B native peak; 326,664,192 B runner peak; zero reveal/MPS/GPU | O1C-0071 later proves ranked order strongly active but static same-sign reassertion zero-gain; next use one-shot backtrack release | [Result](research/O1C0070_APPLE8_VAULT_PHASE_READER_RESULT_20260719.json) |
| `O1C-0069` | 2026-07-19 17:08 | The 190 phase-0 exclusions perturb a forced-phase-1 trajectory enough to expose another exact population when both readers share the sealed vault | Local 0/lineage 5 requests/actual/bills `512/514/514`; one 2,951-literal input duplicate, 0 novel; vault remains 202 clauses/599,728 literals/2,399,911 B. Decisions `4,517`, propagations `1,192,529`, minimum/root UB `9.111031965569408/262.68644197084643`, terminal assignment and trace SHA `676386a0…` exactly equal O1C-0067; no model/key/truth | `EPISODIC_VAULT_ALTERNATING_READER_NO_GAIN`; exact passive phase-1 fixed point, not vault-global exhaustion | one call; 16.869109 s elapsed; 0.367456 s native wall; 1.080018 s native CPU; 398,032,896 B peak; zero reveal/MPS/GPU | O1C-0070/0071 later close active phase and static ranked reinjection; preserve vault for one-shot backtrack release | [Result](research/O1C0069_APPLE8_ALTERNATING_READER_RESULT_20260719.json) |
| `O1C-0068` | 2026-07-19 16:18 | O1C-0067's duplicate-only fixed point is reader-phase-specific, so one forced complementary phase may expose distinct exact score-threshold exclusions at matched bounded work | Local 0/lineage 4 phase-0 call requests/actual/bills `512/512/512`, zero overshoot; 195 fully emitted, 190 novel, 5 duplicates, pending 0; vault `12→202` clauses, `35,061→599,728` literals, `140,483→2,399,911 B`, SHA `cd523334…`. Decisions `1,330`, propagations `31,944,523`, minimum/root UB `12.8607806294803/262.68644197084643`; no model/key/truth | `EPISODIC_VAULT_COMPLEMENTARY_PHASE_GAIN`; large distinct exact-exclusion population and meaningful mechanism frontier, not recovery, UNSAT or global exhaustion | one call; 21.9159 s elapsed; 5.331635 s native wall; 5.925889 s native CPU; 397,099,008 B native peak; zero reveal/MPS/GPU | O1C-0069/0070/0071 close passive phase, active phase and static ranked reinjection; preserve clauses for one-shot release | [Result](research/O1C0068_APPLE8_COMPLEMENTARY_PHASE_RESULT_20260719.json) |
| `O1C-0067` | 2026-07-19 15:26 | One correctly billed fresh process from the sealed 12-clause vault adds another exact exclusion or reaches a fixed point | Requested/actual/billed `512/514/514`; one `2,951`-literal input duplicate matching zero-based vault index 7 (eighth clause); vault remains 12 clauses/35,061 literals/140,483 B. Decisions `4,517` (-149), propagations `1,192,529` (-38,039), minimum UB `9.111031965569408` (+1.1375488575223374); no key/truth | `EPISODIC_VAULT_SATURATED_NO_GAIN`; exact reader/seed/horizon fixed point, not global vault exhaustion | one call; 4.553662 s elapsed; 0.333463 s native wall; 0.921060 s native CPU; 392,609,792 B native peak | Preserve the work-reducing vault, but change to complementary phase selection or another explicit reader; no replay/blind scaling | [Result](research/O1C0067_APPLE8_EPISODIC_VAULT_CONTINUATION_RESULT_20260719.json) |
| `O1C-0066` | 2026-07-19 13:58 | Canonical threshold-certified no-goods can persist across fresh bounded APPLE8 solver episodes and compound exact pruning without solver-local replay | Episodes grow vault `0→6→12` clauses: ep0 `17,804` literals / `71,431 B`; ep1 adds 6 novel / 17,257 literals with one duplicate, ending `140,483 B`. At requested 512, decisions `4471→4666`, propagations `1178185→1230568`, minimum UB `12.934208247009447→7.973483108047071`; ep2 stops adapter validation on `joint-score-sieve-v5 soft conflict ledger differs`; no key/truth | `EPISODIC_VAULT_OPERATIONAL_TERMINAL`; positive bounded efficacy before operational stop, neither scientific negative nor recovery | 3 calls/intents, 2 completed; requested 1,536/billed 1,025; 0.716103 s native wall; 8.157195 s elapsed; peak RSS `388,907,008→389,234,688 B` | O1C-0067 later repairs billing and finds unchanged-reader saturation; preserve the vault and change reader operator | [Result](research/O1C0066_APPLE8_EPISODIC_VAULT_RESULT_20260719.json) |
| `O1C-0065` | 2026-07-19 12:36 | Exact width-6 compatibility groups turn their tighter public bound into more native Full-256 pruning at matched work | Root UB `292.3061134451→262.6864419708`, minimum UB `13.1979307788→12.9342082470`, cache `60,456→23,080 B`; cuts remain `6→6`, decisions `4471→4471`, propagations `1178185→1178185`; no key/truth read | `O1C65_GROUPED_WIDTH6_EFFICACY_RETAINED`; no strict efficacy gain or recovery | 3.328 s elapsed; 1.985 child CPU; 0.346 s native; 386,547,712 B native peak; one call | O1C-0066 later persists its cuts and O1C-0067 closes unchanged-reader novelty; preserve grouping and change reader operator | [Result](research/O1C0065_APPLE8_WIDTH6_GROUPED_SIEVE_RESULT_20260719.json) |
| `O1C-0064` | 2026-07-19 11:45 | Cause-preserving telemetry plus a 1-GiB envelope lets the repaired APPLE8 4K path reach a valid terminal result | Guarded memory stop after `29.804627625 s`: observed `1,040,285,696 B` at `1,040,187,392 B`; no native result/key/truth read | `O1C64_OPERATIONAL_FAILURE_NO_SCIENCE_RESULT`; exact resource boundary, negative operational result | 30.914 s elapsed; 30.314 child CPU; one call; no fresh/reveal/MPS/GPU | Do not retry or merely raise RAM; couple the already-positive exact width-6 bound to reduce the measured bottleneck | [Result](research/O1C0064_APPLE8_CROSSBLOCK_SIEVE_4K_RESOURCE_FIX_RESULT_20260719.json) |
| `APPLE-VIEW-0009` | 2026-07-19 11:23 | Exact score-aware compatibility groups retain more public factor geometry with less state than frozen pairs | Safe root UB `269.7472723039718→262.68644197084643`; groups `3805→2885`; rows `265256→176912`; indexed bytes `2510008→1710776` | `PUBLIC_EXACT_GROUPED_BOUND_STRICTLY_DOMINATES_PAIR_RELAXATION_NO_SEARCH_CLAIM`; positive bound mechanism, no search/recovery claim | 0.705 s width-6 construction; zero solver/truth/fresh calls | O1C-0065 integrates it and O1C-0066 persists its cuts; preserve the grouping through stdout/soft-limit adapter repair | [Result](research/APPLE_VIEW_0009_EXACT_GROUPED_BOUND_RESULT_20260719.json) |
| `O1C-0063` | 2026-07-19 11:04 | Lifecycle-safe teardown and pending no-good retention repair O1C62 | Repaired path runs `17.763142674 s`, then terminates opaquely under the old wrapper; high-confidence guarded `736 MiB` stop, no science result | `O1C63_OPERATIONAL_FAILURE_NO_SCIENCE_RESULT`; predecessor diagnosis only | one call; zero truth/fresh/reveal | O1C64 later confirms the same memory-growth class with exact telemetry | [Diagnosis](research/O1C0063_RESOURCE_WATCHDOG_DIAGNOSIS_20260719.md) |
| `APPLE-VIEW-0008-MATCHED` | 2026-07-19 09:55 | Explicit exact public P20 and cross-block key-lane consequences improve the O1C61 joint sieve at matched target, score, threshold and work | Requested 512/billed 513 conflicts in both arms; minimum UB `24.7944466611→13.1979307788` below threshold `14.6061787979`; safe trail prunes `0→6`; decisions `9166→4471`; propagations `1227877→1178185`; no key/truth read | `APPLE_VIEW_0008_STRICT_INCREMENTAL_EFFECT_NO_RECOVERY`; first certified Full-256 trail-pruning/search-branch removal in this line, not recovery | 36.8121 s total; 0.451725 s native; 388,644,864 B native peak; one solver call; zero fresh/reveal/MPS/GPU | O1C-0066 later proves bounded persistence; preserve these cuts through stdout/soft-limit adapter repair | [Capsule](runs/20260719_095509_APPLE-VIEW-0008-MATCHED_crossblock-consequence-sieve-v1/RUN.md) |
| `O1C-0061` | 2026-07-19 09:19 | Corrected soft-stop accounting lets the exact O1C57 joint potential expose useful pre-model bound progress | `UNKNOWN` at requested 512/billed 513 conflicts; material root-to-minimum bound drop `267.511666784`, zero trail prunes, no complete model/key | `EXACT_JOINT_SCORE_SIEVE_ACTIVE_NO_RECOVERY`; active bound baseline, explicitly not a search-space-gain claim | 76.6567 s total; 0.419657 s native; 383,713,280 B native peak; one call; zero fresh/sibling/MPS/GPU | Use only as the matched baseline: APPLE-VIEW-0008 now turns the bound into six certified trail prunes | [Capsule](runs/20260719_091954_O1C-0061_multiblock-joint-score-sieve-soft-stop-v1/RUN.md) |
| `O1C-0058` | 2026-07-19 07:08 | Signed one-bit finite differences around the supplied-panel-best eight-block decoy expose key-bit correction direction | Base and primary prefix 8 are both `127/256`, improvement `0`, longest correct confidence prefix `0`; key/clause controls `127/128`; all 13 candidates match `0/8` public blocks; no partial/exact gate | `MULTIBLOCK_BIT_VAULT_NO_DIRECTIONAL_TRANSFER`; fresh Full-256 negative conversion test | 99.07695375 s; 211,124,224 B peak; 34,824 forwards; 112 direct blocks; 2,048 B primary/6,144 B all-arm state; one entropy/reveal; zero solver/sibling/MPS/GPU | Two locally score-improving primary flips do not improve truth alignment; O1C-0061 and APPLE-VIEW-0008 later convert the retained joint score into six safe trail cuts | [Capsule](runs/20260719_070833_O1C-0058_multiblock-bit-vault-gradient-v1/RUN.md) |
| `O1C-0057` | 2026-07-19 06:29 | Additional same-key public blocks compound the unchanged transferred parent-criticality score into stronger complete-key rank | Primary truth ranks `8/7/1/1` of 4,097 across prefixes 1/2/4/8; prefix-8 rotations rank `3581/4037`; truth z `+5.57888245`; frozen prediction passes | `MULTIBLOCK_PARENT_CRITICALITY_COMPOUNDING_TRANSFER`; prospective scorer/orderer, no recovery | 95.8946 s; 193,544,192 B peak; 32,776 forwards; 4,096 native branches; one fresh target/entropy/reveal; zero solver/sibling/MPS/GPU | Roughly 12 bits of discrimination transfer inside the supplied panel; convert the prefix-8 score into partial-assignment/search ordering rather than scaling decoys | [Capsule](runs/20260719_062932_O1C-0057_multiblock-parent-criticality-rank-v1/RUN.md) |
| `O1C-0056` | 2026-07-19 06:17 | One deepest/current-level exact clause owner concentrates causal negative credit enough to close W11 | `UNKNOWN` at 512 conflicts/513 decisions/12,013,641 propagations; 512/512 clauses select exactly one current-level owner, discard 2,150/2,662 matched members, and still touch 18 cells/seven groups; 142 reorders, 502 repeats | `CONSUMED_POST_REVEAL_EXACT_CLAUSE_ROLE_CREDIT_SCREEN`; negative | 5.687863334 s total wall; 1.928103 s native wall; 127,057,920 B peak; one call; 2,662 B state; zero tuning/fresh/sibling/MPS/GPU | Localization is exact and removes fan-out, but fixed negative conflict credit still fails; utility-conditioned work is parked behind O1C-0059 and its matched APPLE8 augmentation | [Capsule](runs/20260719_061710_O1C-0056_clause-role-credit-screen-v1/RUN.md) |
| `O1C-0055` | 2026-07-19 05:37 | Exact learned-clause membership localizes causal negative credit at W11 | `UNKNOWN` at 512 conflicts/513 decisions/12,083,477 propagations; 512/512 clauses match, 2,684 members and 2,057 penalties, but only 18 unique cells/seven groups; 167 reorders, 502 repeats | `CONSUMED_POST_REVEAL_EXACT_LEARNED_CLAUSE_SCREEN`; negative | 4.951483 s wall; 127,057,920 B peak; one call; 2,662 B state; zero fresh/sibling/MPS/GPU | Exact hook works, but all-member blame reproduces O1C-0052 diffusion; choose one member by exact clause role | [Capsule](runs/20260719_053703_O1C-0055_learned-clause-credit-screen-v1/RUN.md) |
| `O1C-0054` | 2026-07-19 05:23 | Independent admissible factor maxima can preserve O1C-0047's complete-state joint score through a bounded Full256 beam | Public Full256 0/256, truth prefix first lost at stage 5 `(9,10)`, top/min Hamming 120/116; post-reveal W11 reaches 1,024 pops/14 forwards with zero certified leaves | `CONSUMED_POST_REVEAL_GLOBAL_BOUND_SCREEN`; negative | 2.732337 s wall; 2.704926 s CPU; 88,031,232 B peak; 270 forward evaluations; 24,624 B logical Full256 state; zero solver/fresh/sibling/MPS/GPU | Exact W12 score rank 5 does not survive independent factorwise maxima; close the separable relaxation/beam and move to exact learned-clause membership | [Capsule](runs/20260719_052346_O1C-0054_global-factor-bound-screen-v1/RUN.md) |
| `O1C-0053` | 2026-07-19 04:38 | One positive `+32` update to the deepest surviving exact action identifies the retained causal frontier at W11 | `UNKNOWN` at 512 conflicts/513 decisions/12,068,568 propagations; 512 support updates (`16,384` units), 111 action reorderings, only two differentiated groups | `CONSUMED_POST_REVEAL_SURVIVOR_SUPPORT_SCREEN`; negative | 5.326337 s wall; 127,893,504 B peak; one call; 2,646 B state; zero fresh/sibling/MPS/GPU | Survival is too coarse: close it and credit exact learned-clause/first-UIP antecedent membership; the post-result truth diagnostic is not fresh evidence | [Result](research/O1C0053_DEEPEST_SURVIVOR_SUPPORT_SCREEN_RESULT_20260719.md) |
| `O1C-0052` | 2026-07-19 04:02 | Four addressed action cells per pair repair O1C-0051's polarity aliasing at W11 | `UNKNOWN` at 512 conflicts/513 decisions; 162/448 selections reordered, 18 cells differentiated, but 502/513 decisions still repeat and every visited cell is penalized | `CONSUMED_POST_REVEAL_PATTERN_ACTION_CREDIT_SCREEN`; negative | 5.098156 s wall; 128,303,104 B peak; one call; 2,646 B state; zero fresh/sibling/MPS/GPU | Conflict undo cannot identify the guilty action; reward the deepest surviving trail action once before exact proof attribution | [Capsule](runs/20260719_040242_O1C-0052_pattern-action-credit-screen-v1/RUN.md) |
| `APPLE-VIEW-0007` | 2026-07-19 03:37 | Exact proof-DAG predecessor paths in a bounded static state transfer conflict-closing order beyond APPLE6 unary membership | Raw edge order loses `1,340` vs exact unary `1,268` vs best fixed `1,031`; certificate `1,003` beats fixed `1,015` but loses unary `997` and cannot pass; all 28 wrong passes and truth controls exact | `HELDOUT_STATIC_EDGE_SCHEDULER_NEGATIVE`; no key-generation/entropy claim | 84.397724 s wall; 83.777569 s CPU; 68,321,280 B peak; 113,570 B frozen state; zero sibling/MPS/GPU | Root 11 occurs in 12 BUILD proofs with zero edge support and lands at position 335; close static/global reader and move to live action-conditioned context without rescue sweep | [Result](research/apple_view_7/apple_view_7_report.md) |
| `APPLE-VIEW-0006` | 2026-07-19 03:11 | BUILD proof participation in a bounded addressed state transfers a useful c31 switch order to disjoint Full20/Full256 candidate filters | Raw learned order loses `1,268` vs best structural `1,031` first-conflict switches; replayed certificates win 4/4 at `248/248/251/250` vs `251/252/257/255`, aggregate `997` vs `1,015`; all truth controls complete | `HELDOUT_CERTIFICATE_TRANSFER_WITH_SCHEDULER_LOSS`; no key-generation/entropy claim | 64.317798 s wall; 64.166830 s CPU; 62,226,432 B peak; 1,346 B frozen state; zero sibling/MPS/GPU | Unary proof membership transfers exact core relevance but not conflict-closing order; APPLE7 has now tested and closed its static edge successor | [Result](research/apple_view_6/apple_view_6_report.md) |
| `APPLE-VIEW-0005` | 2026-07-19 02:55 | Sparse joined c31 identities reject complete wrong Full256 candidates exactly | 20/20 exact conflicts; independently replayed slices use `250–265/336`, best 250; all truth controls complete | `CONSUMED_FULL256_CANDIDATE_FILTER`; no key-generation/entropy claim | 30.812515 s wall; 56,573,952 B peak | Eventual proof membership beats immediate gain on the consumed matrix; transfer it before any further same-target work | [Result](research/apple_view_5/apple_view_5_report.md) |
| `APPLE-VIEW-0003` | 2026-07-19 02:15 | Uniform low-to-high carry recurrence exposes a cheap Full256 wrong-key filter | Depths 0..30 determine 0 final bits and reject 0/32 probes; depth 31 determines 512 and rejects 32/32; 0 recovery/entropy claim | `EXPLORATORY_FULL256_NEGATIVE`; deterministic unsealed target | 13.291865 s; 27,295,744 B peak; 1,056 abstract blocks; zero sibling/MPS/GPU | Forward-only carry truncation has a full-computation cliff; preserve correlations or propagate from both ends | [Result](research/apple_view_3/apple_view_3_report.md) |
| `O1C-0048` | 2026-07-19 01:46 | Reversible global pair envelopes preserve O1C-0047's complete-state orientation in exact search | Full-256 0/4; residual maxima internal/primary/key/clause `8/9/9/9`; W8 conflicts `217/75/195/89`; W9 `UNKNOWN/155/331/167`; frozen global gate fails | `CONSUMED_SEARCH_DIAGNOSTIC`; residual rows post-reveal | 9.362067 s; 128,122,880 B peak; 12 calls; zero fresh/sibling/MPS/GPU | Static pairs restore primary-over-rotation specificity but not the all-arm gate; close this adapter and add attacker-visible online group credit | [Capsule](runs/20260719_014625_O1C-0048_pair-envelope-search-v1/RUN.md) |
| `APPLE-VIEW-0002` | 2026-07-19 | Quotient independent lifted addition carries out of the full public relation | Carry rank `512`, exact key rank `0`, exact recoveries `0/8`; every double-round carry group spans all output dimensions | `EXPLORATORY_FULL256_NEGATIVE`; deterministic unsealed targets | 5.851181 s; 34,553,856 B peak; zero MPS/GPU | Independent carries erase every linear key parity; only global exact carry-depth substitution remains meaningful | [Result](research/apple_view_2/apple_view_2_report.md) |
| `O1C-0047` | 2026-07-19 00:40 | The transferred signal is global over complete assignments and survives nested residual-cube ranking | Truth ranks W8 `1/256`, W12 `5/4096`, W16 `50/65536`; rotations W16 `60592/43059`; primary top-256 contains uniquely verified key | `POST_REVEAL_CEILING`; 240 truth bits fixed, no Full-256 attack claim | 67.546893 s; 89,325,568 B peak; 65,536 forward evaluations; zero fresh/sibling/MPS/GPU | Global score yields 10.356 bits local search compression; build a pre-reveal joint-group/prefix scheduler, not another unary marginal | [Capsule](runs/20260719_004019_O1C-0047_global-criticality-residual-beam-v1/RUN.md) |
| `APPLE-VIEW-0001` | 2026-07-19 | Public ChaCha feed-forward fixed-point projection or output-Hamming descent exposes Full-256 key direction | 32 targets; holdout gain -0.484 key bits, AUC 0.50572, direction accuracy 0.49854, exact recoveries 0 | `EXPLORATORY_FULL256_NEGATIVE`; deterministic unsealed targets | 10.478 s; 43.43 MB peak; 21,108 R20 core evaluations; zero MPS/GPU | Output distance can be optimized without approaching the key; close fixed-point/local-output-fitness descent | [Result](research/apple_view/apple_view_result.md) |
| `O1C-0046` | 2026-07-19 00:24 | Key-only external decisions preserve O1C-0044's primary orientation while native CDCL owns internal variables | Full-256 0/4; residual 9 internal UNKNOWN, primary SAT/87, key rotation SAT/331, clause rotation SAT/46; primary has no matched control margin | `CONSUMED_SEARCH_DIAGNOSTIC`; residual rows are post-reveal ceilings | 7.767220 s; 122,552,320 B peak; 12 calls; zero fresh/sibling/MPS/GPU | Internal-variable competition was costly, but key-only greedy marginals still lose to matched clause rotation; move the unchanged global score to bounded prefixes/activation | [Capsule](runs/20260719_002450_O1C-0046_key-only-criticality-search-v1/RUN.md) |
| `O1C-0045` | 2026-07-19 00:10 | The frozen rank-54 reader reduces exact search work after lossless local-factor compilation | Full-256 0/4; residual 9 internal UNKNOWN, primary SAT/281 conflicts, rotations SAT/69 and SAT/129 | `CONSUMED_SEARCH_DIAGNOSTIC`; residual rows are post-reveal ceilings | 17.290067 s; 130,269,184 B peak; 12 calls; zero fresh/sibling/MPS/GPU | Factor geometry expands 8→9, but all-variable scheduling erases primary specificity; decide keys only next | [Capsule](runs/20260719_001005_O1C-0045_criticality-live-search-v1/RUN.md) |
| `O1C-0040` | 2026-07-18 22:22 | The transferred occurrence field ranks the true complete execution above attacker-generated decoys | Raw truth ranks 1905/4097 and 2292/4097; surprise 1078/4097 and 1461/4097, dominated by key rotation 107/4097 and 423/4097 | `POST_REVEAL_DIAGNOSTIC` negative; consumed targets | 3.981557 s; 101,466,112 B peak; 8,194 forward evaluations; zero solver/sibling/MPS/GPU | Close clause-occurrence scoring; move to branch-exclusive signed antecedent chains | [Capsule](runs/20260718_222255_O1C-0040_relation-candidate-rank-v1/RUN.md) |
| `O1C-0039` | 2026-07-18 22:02 | A BUILD-frozen signed proof-clause contrast transfers target-specific key-to-internal relation orientation | Both DEVELOPMENT targets exceed chance: 55.09%/56.99%, pooled 397/711 = 55.84% versus key/factor rotations 52.88%/49.51%; Full-256 recovery 0 | `TEST` attacker-valid relation transfer; no entropy or recovery claim | 12.202150 s; 142,262,272 B peak; 18 exact calls; zero sibling/MPS/GPU | Freeze H16/`|J|=0.5`; test complete-candidate rank, then live reversible guidance only on a positive separation | [Capsule](runs/20260718_220217_O1C-0039_proof-clause-relation-v1/RUN.md) |
| `O1C-0038` | 2026-07-18 21:20 | The unchanged exact ChaCha relation can close a nonzero O1-ordered residual once every supplied prefix bit is correct | Full key verified for residual widths `0/1/2/4/8` at 512 conflicts; residual `8` takes 89 conflicts / 135,441 us; residual `9` remains UNKNOWN through 32,768 conflicts | `POST_REVEAL_CEILING`; consumed target, no attacker-valid recovery claim | 11.494730 s; 139,575,296 B peak; 10 calls; zero sibling/MPS/GPU | Exact bridge has an eight-bit completion zone; next reduce effective width with attacker-valid relation/proof factors | [Capsule](runs/20260718_212009_O1C-0038_exact-residual-completion-v1/RUN.md) |
| `O1C-0037` | 2026-07-18 21:10 | Frozen O1 scores improve exact full-round search when used as reversible first-encounter key decisions | Exact truth ceiling recovers in 5,065 us; real O1 and shuffled recover 0; one wrong hint is not repaired through 32,768 conflicts | `TEST` plus explicit post-reveal ceilings; consumed target | 14.513263 s; 139,853,824 B peak; 12 calls; zero sibling/MPS/GPU | Close key-phase-only guidance; retain exact adapter for relation factors and residual ceilings | [Capsule](runs/20260718_211056_O1C-0037_relational-guided-search-v1/RUN.md) |
| `O1C-0022` | 2026-07-18 19:06 | Frozen O1C-0019 packet deltas compound in the exact 352-byte addressed vault | `CROSS_COORDINATE_DILUTION`: K256 int8 `-1.181837` bits; every fixed arm negative or nonportable; best post-reveal complement ceiling `120/210`, `118/204` | `RETROSPECTIVE`; consumed BUILD folds | 70.218 elapsed s; 284.1 MiB peak; zero solver/entropy/sibling/MPS/GPU | Close this unary packet/vault line; do not run derivative hot readers or residual backend | [Capsule](runs/20260718_190629_O1C-0022_o1c19-causal-vault-build-loo-v1/RUN.md) |
| `O1C-0019` | 2026-07-18 18:18 | Learned O1 reader/picker extracts and routes portable fullround all256 proof evidence | `BUILD_LOO_NO_TRANSFER`: learned policy `-0.271090`; raw learned `+0.312764` but untrained `+0.371233` | `RETROSPECTIVE`; consumed BUILD folds | 2,467.325 elapsed s; 345.7 MiB peak; zero new solver/entropy/sibling/MPS/GPU | Learning and live routing add no effect; exact readers were consumed once by O1C-0022 | [Capsule](runs/20260718_181855_O1C-0019_full256-multiresolution-build-loo-v1/RUN.md) |
| `O1C-0034` | 2026-07-18 18:10 | Frozen A469 bucket-local positive interaction rescues the retained all256 A465 fields | `NOT_REPLICATED`: A465 `47/239` becomes A469 `56/239` | `TEST`; retained consumed fields | 0.002521 scientific-path s; zero solver stages/targets | Close A448--A469 all256 transfer family | [Capsule](runs/20260718_181054_O1C-0034_a469-retained-two-target-full256-transfer-v1/RUN.md) |
| `O1C-0033` | 2026-07-18 18:06 | Exact A460/A462/A463 switching wavelengths and A465 cubic PoE preserve A448's all256 byte advantage | `NOT_REPLICATED`: truth ranks remain `47/239` | `TEST`; retained consumed fields | 1.068837 scientific-path s; zero solver stages/targets | A465 does not repair the missing-complement transfer | [Capsule](runs/20260718_180604_O1C-0033_a465-retained-two-target-full256-transfer-v1/RUN.md) |
| `O1C-0032` | 2026-07-18 17:51 | The unchanged A448/A442 byte-3 ordering repeats on disjoint consumed DEVELOPMENT-0000 with 248 complement bits free | `NOT_REPLICATED`: baseline/proof/hybrid ranks `242/236/239`; final `239/256` after RFC `47/256` | `TEST`; consumed repeat, no fresh target | 48.298 measured wall s; 256 cells / 1,024 stages; 204.1 MiB peak; no MPS/GPU | Close A448 once; do not resweep | [Capsule](runs/20260718_175112_O1C-0032_a448-proof-byte3-development-repeat-v1/RUN.md) |
| `O1C-0031` | 2026-07-18 17:44 | Exact A448 proof/A442 ordering retains a better-than-median byte-3 rank with every other key bit unknown | consumed RFC rank `47/256`; repeat required before any fresh claim | `TEST`; consumed screen | 55.290 measured wall s; 256 cells / 1,024 stages; 180.1 MiB peak; no MPS/GPU | Positive single target authorized exactly one unchanged consumed repeat | [Capsule](runs/20260718_174416_O1C-0031_a448-proof-byte3-full256-transfer-v1/RUN.md) |
| A296 full256 byte-2 transfer | 2026-07-18 15:05 | The unchanged shallow sibling reader transfers from residual W24/W28 cubes to a byte intervention with 248 other bits unknown | `CLOSED_NULL_DOES_NOT_GENERALIZE`: consumed `118/61/9`, fresh `230/256`, rank-product `p=0.1766` | Exact direct transfer; one fresh EVALUATION target | 201.244 s wall across four 256-cell/1,024-stage cubes; no MPS/GPU | Literal mechanism is cheap and executable, but its ordering does not generalize to all256 | [Result](research/A296_FULL256_BYTE2_TRANSFER_20260718.md) |
| `O1C-0030` | 2026-07-18 13:44 | Exact-cutoff conflict asymmetry should amplify the matching coordinate's odd self-ancestry innovation across incremental H64/H65/H96 frontiers | `RETROSPECTIVE_BREADCRUMB_NO_STRONG_GATE`: primary `-0.680620` bit/key, cumulative `-0.097788`, deranged control `+0.779642`; primary beats cumulative 0/4; 0/4 exact keys in top 65,536 | `RETROSPECTIVE`; consumed BUILD only, no fresh efficacy claim | 7.381760 CPU / 7.455637 measured wall s; 62.70 MiB peak; 168,648 persistent B; zero solver/entropy/sibling/MPS/GPU | Local hard q-to-same-coordinate attachment is contradicted. Preserve the unstable active diagonal only as a post-result breadcrumb and test learned global/live routing next | [Capsule](runs/20260718_134406_O1C-0030_incremental-diagonal-frontier-v1/RUN.md) |
| `O1C-0029` source freeze | 2026-07-18 12:53 | Hot calibration over one persisted real packet field | `PARKED`; upstream O1C-0022 is finalized null | `INSTRUMENT`; unrun | zero scientific work | Preserve for a future positive field; do not execute on current packets | [Design](research/O1C0029_STACKED_HOT_CALIBRATION_DESIGN_20260718.md) |
| `O1C-0028` | 2026-07-18 10:35 | Complete K256 O1C-0022-shaped packets can be transposed once into an allocation-invariant V2 state and safely queried by O1-O-shaped hot readers | `HORIZON_MAJOR_HOT_ROUTING_PASS`; 14/14 gates, 64/64 allocation repeats byte-identical, two hot bindings, 13 cold replay probes, exact legacy wire ABI | `VALIDATION` synthetic mechanism only; no ChaCha20 signal/recovery or authoritative O1C-0023 claim | 0.112165 CPU / 0.123936 measured wall s; 42.8125 MiB peak RSS; 25,128 B/state; 378,809 persistent B | Horizon-major transposition removes artificial coordinate-order decay; V1→V2 is one cold migration, then reader iteration is sub-second and replay-free | [Capsule](runs/20260718_103518_O1C-0028_horizon-major-hot-routing-full256-v1/RUN.md) |
| `O1C-0027` | 2026-07-18 09:02 | A fixed all-256 resonator bank is a T-independent sufficient statistic for late-bound slot/temperature readers after one-pass ingestion | `POLYPHASE_SUFFICIENT_STATE_PASS`; 12/12 gates, four distinct normalized readers from one state hash, exact rechunk/swap/serialization invariants and three hard replay boundaries | `VALIDATION` mechanism only; no cryptanalytic signal/recovery claim | 0.081856 CPU / 0.094719 measured wall s; 39.390625 MiB peak RSS; 25,096 B/state; 164,132 artifact B | O1 can run continuously while reader weights/temperature change instantly; encoder/kernel/phase changes still require replay. Feed real causal packets next instead of rerunning synthetic streams | [Capsule](runs/20260718_090248_O1C-0027_polyphase-sufficient-state-full256-v1/RUN.md) |
| `O1C-0026` formal runner source freeze | 2026-07-18 | The selected proxy can execute exactly once with truth-safe BUILD-LOO freezes, bounded state and result authority derived only from a complete semantic capsule | Source `7855492`; exact O1C-0023 gate, 4 BUILD/0 DEVELOPMENT, 64 fits, 4,927,488 alpha-bit and 4,096 diagnostic evaluations, four transient 8-KiB state replays over 1,024 coordinates from persisted weights to persisted/reloaded logits, 120 indexed artifacts | `INSTRUMENT`; conditional, unreserved, no scientific run/result/signal; activated capsule is `RETROSPECTIVE` | 23 focused tests; 33 pass/1 skip/61 subtests plus 12 pass/5 subtests in neighbors; 0 formal scientific work | Candidate result is not closure authority; only completed verified metrics can close the exact proxy fingerprint, while all operational failures close nothing | [Config](configs/proof_ancestry_pair_residual_run_v1.json) |
| `O1C-0025` source freeze | 2026-07-18 | Native full-256 logits can enter the exact global frontier | `PARKED`; current O1C-0022 logits are negative | `INSTRUMENT`; no scientific run | zero scientific work | Reuse only for a future positive posterior | [Design](research/O1C0025_LOGIT_FRONTIER_HANDOFF_DESIGN_20260718.md) |
| `O1C-0026` proxy v2 source freeze | 2026-07-18 | A balanced self-plus-offdiagonal ancestry-touch x proof-context basis can expose interaction orientation collapsed by the frozen scalar output | Source `0af57fb`; 768D deterministic v2 projection, all-256 pair derangement, scale-invariant offset ridge and exact 8,192 B reader+posterior state; four real BUILD FAP primary/shuffle replay is equal-scale and distinct | `INSTRUMENT` / `RETROSPECTIVE_STRUCTURAL_ONLY`; conditional, unreserved, no label/key-signal result | 1.609594 wall s; 105,955,328 B process peak; 8,231,208 source B; 0 labels/targets/solver/entropy/MPS/GPU | Self-touch is 4.87x denser/8.82x stronger than one offdiagonal cell; global sqrt(256) scaling retains it without diagonal collapse; proxy null cannot close R07 | [Probe](research/O1C0026_BUILD_ONLY_STRUCTURAL_PROBE_V2_20260718.md) |
| `O1C-0024` | 2026-07-18 | The least-uncertain-bit cube is not a global factorized beam; an exact all-coordinate frontier can recover excluded high-probability keys and honestly measure burned search concentration | `EXACT_GLOBAL_FRONTIER_VALIDATED_BURNED_NULL`: synthetic 20-round truth rank 4 while legacy excludes it; burned target 0/65,536 exact, MAP H117, best H110 at rank 15,405; 4,096 exact public checks null | `RETROSPECTIVE` decoder validation and burned diagnostic; no cipher signal | 2.438 CPU s; 2.454 wall s; 109.922 MiB peak; 2,890,445 artifact B; 0 solver/entropy/sibling/GPU | Global beam geometry is fixed; O1C-0016 posterior remains far too flat, so improve evidence orientation rather than K | [Run capsule](runs/20260718_035947_O1C-0024_exact-factorized-posterior-frontier-v1/RUN.md) |
| `O1C-0022` source freeze | 2026-07-18 | Frozen incremental O1C-0019 packet evidence into the 352-byte vault | Superseded by completed O1C-0022 result above | `HISTORICAL INSTRUMENT` | zero scientific work in this freeze row | See real result; do not repeat | [Result](research/O1C0019_O1C0022_FULL256_BRIDGE_RESULT_20260718.md) |
| `O1C-0021` pre-run | 2026-07-17 | A bounded O1 state can autonomously learn delayed reliability and exactly accumulate weak contradictory evidence over 256 coordinates | Source frozen at `4ba1cc6`; prior broad scratch DEV 256/256 on 2/2 seeds in 134.523 s; independent 273-byte FSM and exact work ledgers hardened; 31 focused tests and three audits clear; formal EVAL untouched | `INSTRUMENT` pre-run only | no formal compute/entropy; source work only while sibling production is active | Enumerable operator has a smaller O1-O-targetable FSM ceiling, so the formal result measures autonomous learning/streaming rather than O1 necessity | [Config](configs/causal_evidence_stream_256_v1.json) |
| `O1C-0020` | 2026-07-17 | A BUILD-trained O1 gate can select all 256 bindings from a unified stream and preserve them exactly through at least `2^20` distractors without an oracle deployment mask | `EXACT_256_LEARNED_GATE_RETENTION`: 12/12 cells at 256/256, TP 256/FP 0/FN 0; nested live state byte-exact; all longest-stream controls fail | `VALIDATION` synthetic retention; terminal (a), no cipher claim | 9.553 CPU s; 9.915 elapsed s; 438,747,136 B peak; 352 B live state | Learned routing plus exact addressed vault closes retention; next test must learn causal evidence accumulation rather than explicit binding storage | [Run capsule](runs/20260717_211433_O1C-0020_selective-mqar-256-learned-gate-v1/RUN.md) |
| `O1C-0019` source freeze | 2026-07-17 | Incremental packet learning plus stationary credit | Superseded by completed O1C-0019 result above | `HISTORICAL INSTRUMENT` | zero scientific work in this freeze row | See real result; do not repeat | [Result](research/O1C0019_O1C0022_FULL256_BRIDGE_RESULT_20260718.md) |
| `O1C-0018` | 2026-07-17 | A reveal-delayed O1 reader can learn attacker-valid full-round paired-proof orientation and a true reward critic can select more information per work | `NO_RAW_SIGNAL_PICKER_UNINTERPRETABLE`: raw learned mean -1.284644 bits; W1 true +0.326847/+0.160175 and true beats shifted in all 6 cells, but static wins mean IAUC and hard coverage/hash dominate selection | `TEST` negative full-round gate with autonomous-picker breadcrumb | 545.024 CPU s; 510.875 wall s; 315,703,296 B peak; 3,072 native branches | Remove cumulative-query double integration; packetize horizons; stationary reader-bound credit; all-address preview; soft no-starvation plus STOP | [Run capsule](runs/20260717_152827_O1C-0018_full256-online-real-gate-dev-v1/RUN.md) |
| `O1C-0017` | 2026-07-17 | A bounded O1 reader can autonomously discover one oriented channel among 330 anonymous channels and retain all 256 addressed readings without target-time updates | `MECHANISM_PASS`: 3286/4096 bits, +42.308742 bits mean compression, 80.225% accuracy, 16/16 positive; +46.701 over ablation, +42.765 over shuffled, +47.231 over raw end state | `VALIDATION` synthetic mechanism; no crypto/picker claim | 78.089 CPU s; 79.853 wall s; 286.438 MiB peak; 29,184 action observations | Anonymous signal discovery works; raw holographic end state is crosstalk-limited while the exact Bit-Vault retains the learned readings | [Run capsule](runs/20260717_140953_O1C-0017_full256-online-self-discovery-v1/RUN.md) |
| `O1C-0016` | 2026-07-17 | Frozen h96 and equal-logit h96+h65 remove transferable code length on 32 new full-256 output-only keys | `NOT_REPLICATED / DO_NOT_PROMOTE`: 4093/8192 bits, -0.078249 bit/key, 11/32 positive, paired z -0.555, null-like byte/block ranks, 0 exact keys | `VALIDATION` negative; lifecycle/integrity pass | 1972.625 CPU s; 1620.537 wall s; 414.813 MiB peak; 17,920 branches | h65 primary/shuffled target compression corr 0.999905 exposes common-mode difficulty; learn nuisance rejection and residual orientation online | [Run capsule](runs/20260717_115325_O1C-0016_full256-polyphase-blind-replication-v2/RUN.md) |
| `O1C-0015` | 2026-07-17 | The fixed h96+h65 polyphase reader transfers to 32 new full-256 output-only keys | Operational resource failure after all 32 reveals occurred in memory; no evaluation or reveal receipt persisted, so no scientific metric or classification exists | `OPERATIONAL_FAILURE`; no scientific result | CPU >1600 s; wall >1400 s; RSS >384 MiB; exact values unavailable; 17,920 branches | Burn all 32 targets; rerun the identical science as O1C-0016 with truthful pre-reveal accounting and corrected soft ceilings | [Failed capsule](runs/20260717_103252_O1C-0015_full256-polyphase-blind-replication-v1/RUN.md) |
| `O1C-0014` | 2026-07-17 | O1C-0013's exact h96 bytes remove code length on eight new full-256 output-only keys without refit | `NOT_REPLICATED`: 1053/2048 bits, +0.233784 bit/key, conditional z 1.819, +1.524765 over shuffled, but 4/8 positive, paired z 0.838, controls mixed, 0 exact keys | `VALIDATION` negative with positive aggregate breadcrumb | 306.195 CPU s; 245.756 wall s; 302.578 MiB peak; zero sibling/GPU work | Unary h64/h96/h65 remain positive, coarse ARX/Motif arms turn negative; freeze h96+h65 once on 32 new keys | [Run capsule](runs/20260717_084847_O1C-0014_full256-frozen-reader-blind-replication-v1/RUN.md) |
| `O1C-0013` | 2026-07-17 | BUILD/CAL full-256 paired-proof fields can learn a target-independent causal orientation that lowers sealed output-only key NLL | First positive blind breadcrumb: 259/512 bits, +0.088922 bit/key, +3.306254 bit/key over shuffled; controls all negative; 0 exact keys | `TEST` prospective signal; replication required | 392.188 CPU s; 314.384 wall s; 321.906 MiB conservative peak; zero sibling/GPU work | Two targets split -0.186702/+0.364545; freeze the exact reader and replicate on eight new keys without refit | [Run capsule](runs/20260717_075537_O1C-0013_full256-multikey-causal-calibration-v1/RUN.md) |
| `O1C-0012` | 2026-07-17 | All 512 opposite assumptions can emit complete closed proof prefixes into a bounded full-256 O1 causal state | Mechanism passed: 256 bits, 1,536 frontiers, 17,408 B state; known-key diagnostic negative at 119/256 and -86.780 bit compression | `TEST` mechanism; no inverse claim | 58.032 CPU s; 49.199 wall s; 317.281 MiB conservative group peak; zero sibling/GPU work | The W52 `(7,1,4)` orientation is not portable; horizon 96 alone gives 139/256 on one key and must be tested cross-key | [Run capsule](runs/20260717_065248_O1C-0012_full256-paired-causal-sensor-v1/RUN.md) |
| `O1C-0011` | 2026-07-17 | A complete target-independent full-256 ChaCha20 CNF can expose exact coordinate-bound paired-assumption relations under bounded resources | Passed: 32,128 vars, 187,370 template clauses, 656 operators x 32 bit ranges; public instance has 640 public/0 key units; SAT/UNSAT/SAT self-tests | `VALIDATION` infrastructure | 8.692 CPU s; 163.594 MiB outcome peak; 25.415 MB workspace; zero sibling/GPU work | Full-width causal substrate is valid; stream paired solver deltas into O1C-0012 | [Run capsule](runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1/RUN.md) |
| `O1C-0010` | 2026-07-17 | O1C-0009's signed direct orientation transfers without refit | Refuted on 2,048 sealed keys: compression -0.019088 bit, z -0.946; loses to shuffled, output-permutation delta only +0.000962 | `VALIDATION` negative | 2.424 CPU s; 201.969 MiB outcome peak, 245.391 MiB end-to-end; zero sibling/GPU work | Raw end-output regression is closed; move to public-CNF assumption/proof events | [Run capsule](runs/20260717_045214_O1C-0010_full256-signed-direct-replication-v1/RUN.md) |
| `O1C-0009` | 2026-07-17 | Direct, candidate-relative or teacher-distilled full-width readers remove reproducible entropy from unseen public-output targets | Declared gate failed; all CAL scales 0, DEV NLL 256.0, compression 0, transferable bits 0; sealed lifecycle passed | `VALIDATION` negative | 6.923 CPU s; 182.906 MiB peak; 128 fresh keys; zero sibling/GPU work | Post-reveal CAL-only signed direct scale gives exploratory DEV +0.023159 bit; replicate once on a larger new panel, then move upstream | [Run capsule](runs/20260717_040741_O1C-0009_full256-output-only-reader-v1/RUN.md) |
| `O1C-0008` | 2026-07-17 | A strict full-256 public-output attacker/teacher foundation can execute without sibling or accelerator use | Gate passed; 256 unknown bits, 72 contrasts, 2,576 features, 1M decoys, random NLL 256.0, zero target-trace fields | `SMOKE` | 0.996 s; 78 logical blocks; zero sibling/GPU work | The moonshot is now measurable; train the first full-width reader and demand uniform held-out entropy gain | [Run capsule](runs/20260717_031113_O1C-0008_full256-living-inverse-foundation/RUN.md) |
| `O1C-0007` | 2026-07-15 | Low-degree upstream solver evidence can populate a genuine compact O1 memory | Protocol passed; 12 registers, 266 B; A355 rank 73 but exact conditional `p=0.593506`; target-blind A356 order frozen | `RETROSPECTIVE` | 10.799 s; 672 views; zero solver/GPU work | Compact mechanism exists, efficacy does not yet; run the exact decoder once on fresh paired-assumption trajectories | [Run capsule](runs/20260715_174537_O1C-0007_upstream-solver-evidence-bit-vault-freeze/RUN.md) |
| `O1C-0006` | 2026-07-15 | Corrected codec plus adaptive DC-complete registers can form a high-fidelity bounded ceiling | Gate passed; exact A355/A356; 8,014 B, worst Spearman 0.999224; 24/24 orders | `VALIDATION` | 7.347 s; 9 arms; zero solver/GPU work | Full-basis state is table-equivalent and 2.045× larger; move upstream to compact causal/bit evidence | [Run capsule](runs/20260715_154553_O1C-0006_corrected-codec-adaptive-dc-bridge/RUN.md) |
| `O1C-0005` | 2026-07-15 | Distributed slots and dense low-precision state transfer better than sparse single-field support | Gate passed; 4-bit/H1.25, 6,668 B; A349 Spearman 0.990198 | `VALIDATION` | 38.521 s; 72+72 arms; zero solver/GPU work | Precision allocation beats coefficient pruning, but the bank remains full rank | [Run capsule](runs/20260715_135434_O1C-0005_bounded-spectral-memory-tournament/RUN.md) |
| `O1C-0004` | 2026-07-15 | Independently reproduce the complete Direct12 reader and commitments | 52/52 shards, 13,312 cells, all score/order hashes exact | `VALIDATION` | 5.986 s; zero solver/GPU work | Verified input primitive for bounded memory | [Run capsule](runs/20260715_130047_O1C-0004_direct12-532-reproduction/RUN.md) |
| `O1C-0003` | 2026-07-15 | Pin the dirty-source Direct12 dependency set honestly | 71/71 members, 9,882,690 bytes | `SMOKE` | 0.069 s | Lab-owned provenance without sibling mutation | [Run capsule](runs/20260715_123734_O1C-0003_direct12-source-snapshot/RUN.md) |
| `O1C-0002` | 2026-07-15 | Validation-selected raw reader transfers | Failed; familywise `p=0.664` | `RETROSPECTIVE` | 119 readers | Replace scalar selection with structured evidence | [Run capsule](runs/20260715_123236_O1C-0002_retrospective-reader-tournament/RUN.md) |
| `O1C-0001` | 2026-07-15 | Normalize A296/A297 without post-reveal access | 24/24 members; zero labels read | `SMOKE` | 0.360 s | Offline observability path established | [Run capsule](runs/20260715_122529_O1C-0001_stage3-a296-a297-ingest/RUN.md) |

## Reproducibility anchors

| Artifact | SHA-256 |
|---|---|
| `O1C-0182` sequence159 checkpoint / generator / exact live prefix | `40dad17da80ef34f4ed4e51b4031cbab979aedb6729a1f0bf2bd2b9c5ba8c5f1` / `ce46b7ad5f84d75cc9a76e7a01b49e4389c487b91f76283f66ca11c16db4bdc2` / `886bedd189d2196a6d30d66629dee555b474e0838b11931725b9bbb947d2921a` |
| `O1C-0183` sequence175 checkpoint / generator / exact live prefix | `7f871052f953beb071025e48ea8e864744cf89e23047aaea6f618a65f8d1de4e` / `e08638cb382f6452e36254a3736823222988f483299a74c289c77503a48f6d9e` / `a8458a8941d4ef09ac77c1e6612f7b5cb73a40f6ec8b59ad299cf414bd58b7df` (`7fca50f88f43861d4056abb665431d5e96d41a03`) |
| `O1C-0184` self-contained O1C-0155 terminal capsule / generator / frozen transcript / frozen result | `96bdb94db85de6ce7bfd00f0c38ec91bfc0e0df6eba13766109b83d189ec0408` / `0633a5d316ff5285d3f4f0843906a270f5b060ffa4b31e55f1db3bbcc600aa61` / `ac26ec91f9eefc51368ea2d69591186240568345521d3459cd28fc794946df0f` / `adf08537958df0004596d5188a87f95a5c0875e395537c07a1bab7aafcb9a568` (initial `e0422be`, repair `6bb801b`) |
| `O1C-0185` sequence191 checkpoint / generator | `2956509c97961ce2eca4060bcb3b5e8ffaeb4612a227a9246b0f1000ba4a80a3` / `d8163e31c4171a7a9c40a38eb8e9bdcab0da62faa38bf21e9f5b481e882e7dfe` (`573ad3f0fe312432368151302fd72b977da6e22e`) |
| `O1C-0186` sequence199 checkpoint / generator | `847904ea5295d8ba5269100d30cf8674bce886272e01b6e5c9b0206cf16b34c8` / `e0b6cb83cf20621181ae8f84eded9a4b8adb29d5a503ae386764c4fbdc2e47db` (`c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8`) |
| `O1C-0187` sequence223 checkpoint / generator | `cbae452dc639a5ba40f73430ba47ffbf159ad57e5f9794c815b221297628373c` / `5e88a93fba7aefe24bd3e72fd148de319b53b9cb6db94df2f7559ccf22138940` (`6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8`) |
| `O1C-0188` sequence247 checkpoint / generator | `337a5c1e2cff495b37f25206d0a26112c9f350ed4b2cae1e3abe348b3fa2ff7e` / `1b66793911e54de7ddddc608e112a11430f440b259fc35d042c1275f8f0e33b1` (`f24b89f0355fedf2787dd1af166bed26097fac5d`) |
| `O1C-0189` sequence255 checkpoint / generator | `97f6f0f4389798d8fbc65eed708c5647bfb17c36a96581679f626295f92d79c4` / `aee22c13392e005ff64823ad505c4f459c794020c791e587c8649bd8b41db449` (`d417fee8fcc56a0c9302b7aa38a429cfa155de12`) |
| `O1C-0190` sequence287 checkpoint / generator | `a8700eaae06ff4deeca476a1f3b8539ce08eba905a37cbe1d4f1c42794fb58b4` / `1ebd7aa7998f49c440a30e24dac38a64a320e7074ec624aedd47e5494ec1c79b` (`df3b53b01059a49c1727c21b04010ef9e4f84e6b`) |
| `O1C-0191` sequence319 checkpoint / generator | `1b47f8855d1da666f72305dd8cfc30d47af919c26fa2396f309c77f12e08f1c5` / `d86a056c5e92326a6d5f4f42baf956802363c42b66257b84d3689d2d88be4381` (`837026a03b6f3935829e8a7c02dc19d8d23c2ce0`) |
| `O1C-0192` sequence351 checkpoint / generator | `c8b9fa4e5c184b8d25cc784aaab527acb68611b080e5b8b00adfb8515b4840ed` / `6827f421c52ece04d6bf4d0d86aafa3130fa50e99a35be2874ca6a22d396a764` (`f1b1d847fad129a6404d6c0b86a978afd4bab124`) |
| `O1C-0193` sequence383 checkpoint / generator | `4ff7a25215d4eb7db40f632d7c5a183ff5edea93b04fb00184ec9b2a7c8b3ee2` / `41f2a7b97a7ed28c4983f556d2addc198e0e234e322d835f3da212305f6c01cf` (`3d71c6de67e302aebab725d0b042003cf1cff83a`) |
| `O1C-0194` sequence407 checkpoint / generator | `f733263baeec59db5f008ace5aa3c0e7d6268f2f0fdd7b6de44bd26e4df0b43b` / `79681399c6c3fc5989ddba23f2e70fdad21ec060aa9e2ec2a87c973e608ffa09` (`30ab5de8d0df8c94c037cb2c64b9e87e772bcd1b`) |
| `O1C-0195` sequence415 checkpoint / generator | `cb9715cec6a362420c0ddabc5e58ee36bf964eee87b683b09d4ac2baf0f0f5ea` / `bd4f0b68cd3b38b0cd1417481982e15e2f844ff2978ad984298b264421cf90e7` (`cafe25c5dbc57af6b7f7e23ec3f93d019c32cfdb`) |
| `O1C-0196` sequence447 checkpoint / generator | `94f400576e74dca215777607a6da6f77aaa321ab1e888d891aa06fbc04266a63` / `2a755c9d13ab07aaf1b1a1780bafd0060d33037d1e918edbd33cd6c3e1157ab4` (`084281996291b8880edc99ef9d8b0c1c6a28ba3c`) |
| `O1C-0197` dominance-envelope capsule | `65d13697937ce7d8091dd6df03342fb0fc3f0f6f8236d9c4602ca065eeee044f` (`87eba005e8880f9bca3737336a1a72ec42420bc4`) |
| `O1C-0198` sequence463 checkpoint / generator | `9be5d8c3181e4e44a3d7f95dd016617c4c1641d48b4cfc205dd232d1f37f6455` / `ad02e92859a0fd530e7213f891ae2758b99180708f7f4e46e4d5ed2738f8823b` (`26a51025edf8a3ec5dbcda3b58099d7a530591cd`) |
| `O1C-0199` sequence479 checkpoint / generator | `be7b04e922e3f7c04bd00fec63bcc6f1cf0b4adfc467ab59f5ea60d224ecad65` / `6f9a5dbd3697c8436514d55fcf5b25cf3bf40f4ddfa0ff3be3efa92df318ace5` (`f4191f56b7c837bf6b34bae151ccfbbaaaba994f`) |
| `O1C-0200` O1C-0166 terminal capsule / generator / frozen result | `dc52c1d9db73b0f5ead750c2baad6f7d6b9b5b8cba82e4891d11116498d96c81` / `3bd55a228b86b0b00726be2ae7f0e8e42184747f4c34db96e917e8bf020eb901` / `f53ad3eb28d8bf1bd4d0b62a108c1fb5ef7cb73375b4bfd7734c80bb399852b8` (`b5bdd3f259e2bee3d36b4ebba3c34eabc361079e`) |
| `O1C-0201` O1C-0167 r15 pilot capsule / bounded LIVE / ACK / checkpoint projection | `75722db4ee496c2edbe177ab5de6994ae9901c79d73792c3a834fdc2204ade7e` / `198fdb1eb4fc2d16f9c88d3aacc3058569147eebaf8a1c7e19903383b8ecd05b` / `a9f61d68227da7b4f8839ffa1843df3269c41163c1e333af5580149f83c4d00a` / `120fcc317f4ecdf2df646b6bd8216e17f7b50a29d07904149e48b2d0c806db27` (`41e224caac483a84a4fae41dbe5ca5adf804e5e1`) |
| `O1C-0202` O1C-0167 r63 capsule / bounded LIVE / ACK / checkpoint projection | `86ec8166b4c259dd1fa4ab858b2acbb4421684d134479bdb66cec26ec3219632` / `871b59a9fc47996f40116dfabdc68a95dc3314f7a21b9e5c184a3f72f5fa1015` / `0488df4a9e1ee0344032d75fcee1e16542203e21f3066bf28b48e57efae66102` / `9ffa5af37de7f6fd9869a71ed595f0ce72623f0172f55605679c77143ddaaf96` (`7f5d86b12f197516a362a498b9bd230667b0e961`) |
| `O1C-0203` O1C-0167 r95 capsule / bounded LIVE / ACK / checkpoint projection | `503d332263db58b2191bc823295143048204e99a548d97236e74c45a52bc82b5` / `c4d1bce0e21855409671fcf6738ab3ddaab02639e1a3baf83609ac262a69ff83` / `e0612fe503c957b8d6adf333fe4657fabc736abd2c0ccb70950551b1679611f4` / `da7ad0c915e04626d17eefbd0e64e21406e97c6a2843bba9c3812a66f7c1821b` (`f2d3606`) |
| `O1C-0204` O1C-0167 r111 capsule / bounded LIVE / ACK / checkpoint projection | `1c85b6a7c91a721c5ba25461bf507135289f29be20b71858fc6d8566c604ce34` / `5daf818e44cb381abb0c6c28dbe4d313a22873cd7028a29dee552aa914150a4c` / `66d5b4b54528df97f76d2a1892eee7b65bd6dd5f990d72d399f52f0c3798d68d` / `736c5032b1b5762cf8db7b51183bf5972ecaed76b4cc4c154f92839cac2a7f25` (`42318fc`) |
| `O1C-0205` O1C-0167 r127 capsule / bounded LIVE / ACK / checkpoint projection | `084f97058f1a9451da6c45fc585f7a6244e4e2cb36ce08fc94922ea51f7a1681` / `1fc85f01da6ca1b2893d6c149e35f286f0732093c3c2fface1507698fb22489d` / `798509583c3a45142c6a36c54472a226d2ab0917ceb1786eb33ce807f108fc1d` / `67b420f03f7b957239976a8ad84460469f4931ca92268fd019c3912f30abca1a` (`082be9c`) |
| `O1C-0206` O1C-0167 r143 capsule / bounded LIVE / ACK / checkpoint projection | `6901c7cdafe017062a1387c9aae05ede1ebb4ee1273548655e762ae1a67fcd81` / `83be936d78854dbbe61a92c6f65b91eafc8ccb160c10ea4faa0f0df859e117f4` / `2f8bf7cdf28df2ddb56e7333c6d814344f3f386783cc7c7f3c153adffc73ae16` / `11bd39fca4e424a9d4051b5ffe4dc01ced80564d313096385b98c4a83ff3c148` (`5dbd623`) |
| `O1C-0207` O1C-0167 r159 capsule / bounded LIVE / ACK / checkpoint projection | `4d5b7d1610b27915b50cbda06987e9d5d47d506f44116ed1cab049bfd1983281` / `ea095bcd9b2634dd522d2339eea0901177c14dc1b57b2cd69d81084efb741266` / `4d76fd06565610a47c6a0554dcfd49878c776ec9e9cf5a22139c3a1a5d377f51` / `c6c4d74433bb7af886040ab352d6678789a376d5c4bad19a500c068a5d03d22d` (`f4b2661`) |
| `O1C-0208` O1C-0167 r175 capsule / bounded LIVE / ACK / checkpoint projection | `902718bb1f32ef4c1cbf8cf0569e5357cb72676bfa09314b5649029a1651e3a0` / `92f678b9220448ccd317309ba10f96d468bc6b8eb0fa68e4d2327bb4145f8328` / `a96e75452b44021ba6ef62b23954bb62e162e030662c2debd4c3e5ac50be1c9a` / `0b0d21a1398bd884f963372e8147ee03fd9ebe6c093edc50b9cc0ac5be9748b2` (`e2d6350`) |
| `O1C-0209` O1C-0167 r191 capsule / bounded LIVE / ACK / checkpoint projection | `9c727e38ecb0cf47e445677f32d04f5fb5780e1be23983f3f8a32f437029d6f1` / `712665c38567f214caf5f0e503f0217f05655b4efa7968a495bda285bfd1d980` / `befa6bec665eb2bc947e0235a6aee64471779f92c7fa10281910934d5c27001c` / `5364e42adb87ecd5cc0c8eacf8a7f28f11562758e6a69644af97fa1fa35c1f1d` (`671f408`) |
| `O1C-0210` actuator capsule / generated source / native binary / unit binary | `686f3f98acac88fa96dadb4dc9b87c9589fe2b512ace60ad763234b4cd54d785` / `79fcd00c9aa224351058f717c7759055f607050d8d4b2ecd9180b5f199f747b4` / `bff5800ab738e6d5c35c15c7d65fae9145e6c518e00d397581c721577269834f` / `8b90ea92f73f55a745f624737414276b36fe08921409d9f398598859c4659721` (`51c04b2`) |
| `O1C-0213` arm capsule / payload / public selector / natural order | `942a09883f1bf976d236e4c6cfc3460b19b899924321e1d3f56086542603c0f1` / `5178be77346e6aa8251e1e38a1146decbfa361091245bcf9f975e4399885fcc7` / `878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751` / `f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e` (`dc1485b`) |
| `O1C-0213` parallel-v2 capsule / payload / launch gate | `8d2fa6895b15ac3c084724ce7adf517e1da2738094f14592640b590ee1d2fc79` / `74980069a74817ef69518bd0f4a5dd4fa8ee08031180d2f2a1220dfe33a19f67` / `04f873f0fc693c9029724faebf900da09ac6b11b1a805e7607604f2bea843d5b` (`eb67423` / `924a4f9`) |
| `O1C-0232` r223 causal-persistence capsule / generator | `5ea56ddf0b075d316f3738a144aff8417059484ca98061e9f87d40f81aa6e0cd` / `5e89c763923fd9186ad0e3a4691de986a7bf9ce594df651b173128ed77626814` (`a61a1f6b5519b16fd4c31854623ac0cf28916666`) |
| `O1C-0225` O1C-0167 r399 six-GREEN-edge capsule | `d6ebebfe4a20039baec5495aa85c987fe507fa88e4bc626f007f0518b963b26c` (`6a412a9`) |
| `O1C-0226` O1C-0167 r415 renewed-Double-GREEN capsule | `de1e70bee1000a8f286012ce29fd89af4823ac68a4597557f6c2e882e8be7049` (`add5fb9`) |
| `O1C-0227` O1C-0167 r431 four-GREEN capsule | `7d2f336c86d629b30c6f417080c34fb596490341623de9d9835eaa475c098711` (`0603718`) |
| `O1C-0228` O1C-0167 r447 strict-new-K capsule | `11e503633610add505619c5800cedfe9d2d85f3c813db39b39105e14a296d919` (`c19b390`) |
| `O1C-0229` O1C-0167 r463 final-new-K capsule | `aeefca376205883d40c7db7a7c9161ba0d5a18a18401f467965207b48afcb6ee` (`02f940ac3ac97dc2ae78b090b86636e7545eb17a`) |
| `O1C-0230` O1C-0167 r479 tail-rebound capsule | `350a4b950fed5788cbdbb2432bc6f9635844e4000b1f1975e887e4b81c3e7b3a` (`02b92dfbe3e93f44b20f8f035f7d0808a3124f50`) |
| `O1C-0231` O1C-0167 terminal capsule / generator / frozen result | `2b7b6e0f341544779c88dd8f4d4c8a59b08bc2bfa73fe86ac416fc35cfb1fc85` / `75625a9034c55d25442e3decef2618719e7e39fcf7a1369a5bd9b8fe6a25f4f1` / `4be132981fb5775f5c286006a050c14cc04475c609cbe5ba647393a124391718` (`6f72ba9b1c070a7ca661919c2858713390b1029c`) |
| `O1C-0211` O1C-0167 r199 capsule / bounded LIVE / ACK / checkpoint projection | `1c3f47bac65ea78494db96b23f10744d5a0f35d523274f0aaff822269bc12ce2` / `eae20c5d07116aebcecd645f4936bd9d91e8f60105345ad4ab3fe3118c69f3ff` / `42281da453e2c1366917260910cea5971203b253d32183ed8547d80c488bad35` / `da58be89c9d485844aa6240a172831eba361f00862f7a9ce7b3563914913c9e1` (`9f3175a`) |
| `O1C-0212` O1C-0167 r207 capsule / bounded LIVE / ACK / checkpoint projection | `c147bfd72be43ef24c678e953f75e6cf706703c79bc6d2a455f752b7ad55639e` / `3f325b1582474f3f39df91fdffdf4fd5788b6d54b26a768c480efa17ed82f4b1` / `e69428361d066440bafb71a73d6faa0795dff5471cad38719ac54e43a3282134` / `fb3a4926559a2df55dc96e6984cb86d4a6c0b9fa608e625989e451a8c31c6247` (`006c639`) |
| `O1C-0214` O1C-0167 r223 capsule / bounded LIVE / ACK / checkpoint projection | `34a6d2b0bc83b74d79ce34a17547ca2fb3a192bf522092a1acaa9464f7c0dabb` / `24a914cd9cdd19976216a301e4a52806a58ea0880e4b06e7b231fccb51416bfe` / `cc000a8f4cf3e5292a14afc98e51153aa015d9e4b9d0cc85237ee1f04cba1aee` / `80fa3dcd9f477bc88be72492e452aa3ae2036902f581be7710ef626acada4e61` (`7ea440b`) |
| `O1C-0215` O1C-0167 r239 capsule / bounded LIVE / ACK / checkpoint projection | `facf392454a3bdf619c076fa67a796a049f8bee13ec29ca6adf765ef00670168` / `794f4c9cfa0ab534445b68adc15667b63707b5221fc2faf4f45a3c8337284ecc` / `03aea977b51564574b6f8e79f2c360a8978959ccf8502999caf863182eea1bf4` / `96ea6db44290351834e011b94bb9386b69d547df9090a4085689f4bc24977341` (`ca15a49`) |
| `O1C-0181` sequence143 checkpoint / generator / exact live prefix | `5f2e3f548d68d9fdbeca2f61f21fd8a462801f389a85503d98dc4fe87cc452b8` / `980b2f344a1365843188353240ea4fe77502772df14cd2e487cd8c8c28b0f1ee` / `913f11348081bde0069ec496903bc92efe15554219f01833847a34d1a7ad9e9a` |
| `O1C-0168` completed matched-control result / scientific receipt | `8d4224aada1b5c413addda6f59e3a45aef0082955f4bc4a04c756aef07889d87` / `8fe82d22965883b58920a5168807b603065f18816fbea6d5e1bd091b95d1b59c` |
| `O1C-0155` terminal result / full transcript | `adf08537958df0004596d5188a87f95a5c0875e395537c07a1bab7aafcb9a568` / `ac26ec91f9eefc51368ea2d69591186240568345521d3459cd28fc794946df0f` |
| `O1C-0180` sequence127 checkpoint / generator / exact live prefix | `db3c40558cda0c2408fc08587de3aa86b96872f86ef083c0bab9bb7a5c64ae36` / `a91ccf093fda008523f393dfe4ecfcbbc69bd594d8aadf9e2bbeb081293a5833` / `bc586cb17108de3df1886c98f777e5d35c541f67346f436487a8a6bfe82d97ef` |
| `O1C-0179` sequence111 checkpoint / generator / exact live prefix | `40ff702512162a377306ea984bd85ad030176d12781b978ae008b5e0afd12a7d` / `a5c86b2bce4455831b32626fdee0e645de9fc1e24c9feb4718b61b1f22c240e5` / `e3aa4348a1ef827b314fd99e688a9c9fc6ddf6da559532a45d3a6a86f4f982a1` |
| `O1C-0178` inventory closure / pinned generator / 21-clause inventory | `3086503f18b438cb05a4628f76a350937d851d2107f5d1b62377b87afbdc2dad` / `41ae22cc7d8e5027e287016eed24165321f75db42f50b07b1f00cbfc176e56d0` / `8d23658a279f45e2f6fdf22dcc9e6b3b464217577cc83f533557dea860a9028d` (repair commit `594a1da`) |
| `O1C-0177` sequence95 checkpoint / generator / exact live prefix | `c41926b207f9a0188a09fc5c011224699ea1ab7536cea59fc71ac8e9bb893a38` / `2b8154b21897a9c53e02c6522c31d91c7e680a645261eea8db89867bb50a677d` / `8d5d35e9429c06fcc20fa4126b3351770c90826b858447d02c59c91765f37893` |
| `O1C-0176` sequence71 checkpoint / generator / exact live prefix | `87e82b7ad7891b832e0e50e1a05a9dcf574cd6110b9c13beeda00d107d89e677` / `1e6474bd4daa6c34c576766776a84df8ac2de10ab45bba6ca4468115d1928269` / `069d2938e7e0d7150ddefc55736a7fe85ab65fa823a6170537b7b1ec8591c66c` |
| `O1C-0175` sequence55 checkpoint / generator / exact live prefix | `136b118e5a5393389c3b3236bf1e6288ad091103b7b764ea509ca553d0fb0975` / `818d01f74f126e98e268d24c4818d183b94582a1fdc7bd7bac6669ea30b9b3f0` / `121ac63765852bf0ecd12e37bc4d878d22448807035eedb377a4163379f90b46` |
| `O1C-0174` sequence39 checkpoint / generator / exact live prefix | `91465e7665e291204a876c40317cf74c2f0be3fcbd7e08d91c244e20cc5f2793` / `22ea13204ff548f038a38a524f5acf2ca36a7a9b4efd897521655db1ff671022` / `dd22003742a6ada4f316ab3c8cb2a2478ce32dd172c31ab9f063ff20de2913d9` |
| `O1C-0173` sequence31 checkpoint / generator / exact live prefix | `126e00285f2d143c8bd850cf4fce9b7ab4783f85c0009ffe1c16dc9da5f20aa0` / `f0a36e9582aeb6dd1473a2ccddaf96d53ce29796f2357d32b2e7697ac3810712` / `13117cb48dbd99f0b277f76d474f727eb82f082348cb53462822435fe07dfa31` |
| `O1C-0172` live-M238 projection capsule / generator / conditional union membership | `a8a1a0fdcc17885ea8619449d5bd36bad8212596f5bc1d79b4f9ad56d319b442` / `2e96b794ef58da9365980662c848b40d5c983c16330b81c80264ff3ea1cee12c` / `25ecda69e1bf559935e53ec53a33f96847906630149a6f261b63421d8de6fda1` |
| `O1C-0171` exact capsule / generator / final full-key membership | `60baa5ef6769ba6e6ac07da0dca191cb5a677d6b68e7e34c0135807769cc078f` / `621ea61f9b200d82aa439df23a4548dbe333906b169cc1f01c428313ee9b5c03` / `b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b` |
| `O1C-0170` exact capsule / generator / 71,680-key membership | `71bd4fa1e5110e684edde26945abf8c6aef34b21c6d48a90d4f474a42e58a211` / `8b426fb55712c8feba09f9009823ed5f6f343e5cdb3dcc365b384ba452bb8ab5` / `029071f1285da6bd5e5d7cce5739c71b0a2468e46cb5e55cb47565a333ec7709` |
| `O1C-0169` O1C-0166 immutable candidate through r23 | `6570c0ec0d44664bd3983862dcb8e933f78030b7b8156dd91ac0fa7e66523992` |
| `O1C-0159` exact capsule / generator / combined full-key membership | `f2ebb17b6fe87e87dcc4ec0ae0bba0a73c115dfc8ef0ba06ac0550d4937f9206` / `f49a53b4bf76a09e2522998cbaacf48c86b0807876ccfc622b88807b824b625b` / `2a726d32f6559f8bb20e566222d5392a48b94929f2367c44fb1f01ddb5579cf3` |
| `O1C-0158` sealed resident-M242 preflight | `b81b07b11fde3e52521a7d24512acbf7f85712e6996d289144092dba7c843618` |
| `O1C-0155` immutable Q062 milestone | `5294d896319560ab5e50cb0e319a453b1a031964b3b6d731434717e3c4935111` |
| `O1C-0101` result / capsule manifest / intent / invocation | `4237dd1e8a8f95688a166daee082f3b15c3be4b1271e05d89ea12ccde7f115ae` / `9d5d97db2465359ea0f7f918c3d77948540a91fd2098c2eb6ecfd90806deecfc` / `2849e4645b69a33e6c50e53eabb0127db562b58d12dff83e09b717095a69330e` / `8aee7081ab0959e111c8ed9b03eddf9494012d05827f685887c16a82a6a780df` |
| `O1C-0101` native result / stdout / vault / ownership | `f193469b3a7a2dd16275405a441f2f87976d3e9f173e2c1d900d6c4de7d1d045` / `da883130e98f55777e41e8adb37f50f562e95b5b513b6efdc8e17c6f4e6678d9` / `9c2e78a52d8131a2c6bb3e86e547a5aaf0e393f7ef4500fc408f2151f4358f85` / `eba982d5a49d3d640b927f35c0d90606f296017afbb674f3ee76a4ac4052531b` |
| `O1C-0101` evolved bank / receipt / emitted aggregate / chunk | `a8e137b1546076f32902acbb97163ae419ad45e61c4b311a3d8c9c941ba58f01` / `30d25ec825241ab79fae1f704e698fe5d14b535bdb9121a3d6ce891bd3fb1f36` / `07add4a7a99bf4a65b60bb731360de99919f635412a2c2abd80e3f64b24b5d10` / `ecd202118dc31dab92b388a3da5f842301e0de020aad4d7b9ef0a123fde2096c` |
| `O1C-0100` Page 18 / preparation manifest / residency / activation ledger | `5d89bbe07c8b988b4f1ce5dc2a31b860ab59192d3efc02854e27b8f779de417c` / `c0050ae08738f424505a92278759702bee4fcab23139a31137e715087ae437d9` / `90ccbe483bc88bd3f3dd3c945fe65ceddc7bd291035051a305a9d96644db39e2` / `974c530e07a7fbed88212d299e04907177896233871ead02d6837657e5f726cd` |
| `O1C-0100` source / focused tests / carried bank / O1C-0099 failure receipt | `dc7cbb123dc101926c9211870134f48620d4387c001178ac49520f824776b19f` / `5c6e652361fe9076142e1b738969e420e172ff920be74cc91982b0e1c73de04c` / `8100bccf7e463c11b41d97a07017202c5e7ffc37763a76d38114c3044f9fa2fc` / `fd52665283e901bb8237923efba081ee1f20d85e1070e9d5e6b2421e9ada46b4` |
| `O1C-0101` bounded ownership header / focused tests | `852e6838e1c001b1ac04a7f272e70f8e6a56999f08d495b466852667f086c2ab` / `fc61b16dd0850c919a2cc5bc68095339d0828f6c4927b2a7ee906d51d9931979` |
| `O1C-0099` result / capsule manifest / intent / invocation | `2f60c3dc12adea0157534cd67296a0839ac9e17303868f121b1593d36a50611b` / `93fdb7eb7ce828fd6c41a327a5ab1c7c58305e6a6be752dc0812b214b1fbbf9e` / `7791ed49d63abf3dd80707380ba1da233856324d45aaa7046245255f612dd939` / `66c1f8ad609cd818bd89840bbabfb004b82d15b5fbe88e4945f115d1976b7b8e` |
| `O1C-0099` episode / terminal failure / native stdout / stderr | `1a3555689eddb03a7673c00d44f40f964575c3608d02ecf7db21daf159030262` / `fd52665283e901bb8237923efba081ee1f20d85e1070e9d5e6b2421e9ada46b4` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` / `c9d1f777e9922c61d2951155b36a6b3eb2406b8a0e478ecffcf17b73aa18c3b6` |
| `O1C-0098` Page 17 / new chunk / attic union / preparation manifest | `0c25ce470df0945fb05914bab107ecea05531166575ec88ebf7d15bb9a22fbfd` / `c5e9c357eb80c9a32e17c3cc19a1fa6ab2db11e50e5e0d2140fbe46865fee185` / `fbe18682bae134784684e4676dbb1fce1b78d4da27182fb67679a7317b3e9646` / `ba7ad5d9417542d62725ab588dea4a85bc7eff8847f5276bf79a847f44c5470d` |
| `O1C-0098` source / focused tests / carried bank / receipt | `6476f883e978c98208227a609a5c6bf4b985109490d410a93c2103b8de6b04d6` / `4dfbfcdd67b9e06f19c04083f6c0ba8254d302cee633ab8be9492e22c9bb118e` / `8100bccf7e463c11b41d97a07017202c5e7ffc37763a76d38114c3044f9fa2fc` / `050551fc658de62b54b7856996fba0418194c3c2f2608e04a8e9ccc2f51fedad` |
| `O1C-0097` result / capsule artifact manifest / intent / invocation | `19b47ac6512c073d8f2b646d864d81cedfa8f1c2b2a9999f974c119779ae79e3` / `b7d8712b2ade9e5b75ff0d2f76c11907fbcafb3f01cf6e260e82303c08ff0f42` / `956c3f5f0dfa56b7b2cab9f89da962038ceb116d6d59c672ea9ff41c56738888` / `677d85e8e339f776806e0ba388e3030f7aa4af78708f17cfeebe00ec132412d7` |
| `O1C-0097` native stdout / parsed native result / evolved bank | `b6d96e8752b6bd146f6ae99cf846c8a73b89c7464ae88e73d4162b8fb849233d` / `c43e2ab845a204c47d2ce2056ed13f178adec458d32d8639e4b4b15368dabc2a` / `8100bccf7e463c11b41d97a07017202c5e7ffc37763a76d38114c3044f9fa2fc` |
| `O1C-0096` Page 16 / preparation manifest / interpretation | `fb3b56690ec4f50d699c2598dd4fa752376d1609d1e242ee8aa987694cdc48f5` / `68d42b0f4cfaaf8a5b03f4b61515a8032860623dd5517fc87dac87b087a1c7b7` / `c23bdb2791557d909d8d928d717f5f393aa3599794f11aeab5d123d16d37f85a` |
| `O1C-0096` source / focused tests | `958c6ea55699a0ca1480492eec31d610718c6ea2158616582e8cce3f45dfac9c` / `4a73b5e4556ed3d38a9b4ddeb41f3ec369e260893937398ca32c24ecfe302ede` |
| `O1C-0095` result / capsule artifact manifest / persisted intent | `7838ce882a696ce932b36fa11af190aaff0ee0a7673e12bbfdac1b272b2e8c93` / `10c2b0f2f2745bb2a101c116d1ecf9af5c090cf627bf334d96f01e46998d26a6` / `089d65e7270f579c78d5d4ac15d1987cc18d82566ed233039d9e2030b3cb0bad` |
| `O1C-0094` result / interpretation / capsule manifest | `0bc68cb220386239b5dd046a8578777825dca88b6c7a2dfa8bd70be822fdc9a2` / `5fa21befd75c34a53e179d46782d600fa253c2e51e52d58d196f9b41c94dff51` / `5f9fe066ac9a7c7871ca9a1118a77c8bebd95eda1f8f88eae79c63984e59a216` |
| `O1C-0094` config / source / focused tests / quotient JSON | `3d40f6e859d9f7766fa579545c373c39c768455d80971dc3c306921b960ac84b` / `56ea9e520d1bf52b8eaff748d5bb403bf189f83c7e754c08f6cb2923c5483a70` / `223b08c6278a7ec53bbd62ccb94f1c2e8a3312a4ef030e3b5d693de878805ca9` / `0f6eb084847a0a4b2f0556dcae7c5d172e69c4fb1ef8555538c445a215af9e7b` |
| `O1C-0093` preparation manifest / source / focused tests | `187f09309b2d866549441d713f29bfed696c140f5c5a99536001c889f5836a24` / `53c6514bded67f45545bc9036844509b0845eb811a9b26437c4c8dee815fd063` / `6e576fb4786493f92291ec87d10c77eea5b2ae8a6423db7488bab10260229374` |
| `O1C-0093` Page 15 / new chunk / attic union | `71f4b544fd74c7979386bf607d82902dc03c4fe1485404fe8fb7111e970ecfe2` / `5a548f933ab4624aab8c70b3a169e2d47ab284bac55ac853764e725b357f8838` / `d8b9d1d8adadacfede38e9bb278240fcb463c9d0d91b48bca45db0c8a740ae9b` |
| `O1C-0093` live bank / state receipt / occurrence ledger / relations | `97a325c91b9a853a094fcc8b7fd9fafdafe6b5ec4022952e1a86af068c834fca` / `1c69bb329819ff873758e72ccfd69649310e5dd089c68665c34d0a287821c1e6` / `f101a1799f2840e5a219dc3f932ec2318a5eab0000f7a565874fc2018dd5ef98` / `e2fb3072ede6a08a4d018fda320970757e71b9c48dc1547314a6a7f7c71e47c8` |
| `O1C-0092` result / capsule artifact manifest / intent / invocation | `04c4d7673898dd35d9c613ed0f1676dd8f3a60f01b04167b02660b93adfcc16c` / `b91e23706c1a019c30f4de016f4f78e8da3494416e9a5fc69043b5c2fb890eae` / `a2c3f9704755d47bf7cd8158b42cedce423a24e10b5a901f2e43e0f3864fc66e` / `af35bf94ca2b67c723d5bdeba0f5e464bf0d4835cd918476ab3405b24bf9b6d3` |
| `O1C-0092` native build / executable / help stdout / help stderr | `94ced0cc5d8842d353255c079a0eaa63742780dcd7324be5130a3936b6efc9cb` / `bbbd53c71d102b1b2dabfd0d4cfe5ce278763d1336344070f135e08271bee29d` / `b6650420a98baf7a1935c323f9c27d9f6db9a1f51a13fee4f8ee6007804f52e8` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `O1C-0092` final bank / state receipt / emitted-clause aggregate / Page 14 | `97a325c91b9a853a094fcc8b7fd9fafdafe6b5ec4022952e1a86af068c834fca` / `1c69bb329819ff873758e72ccfd69649310e5dd089c68665c34d0a287821c1e6` / `dad3883312e769efb4a650557a8cd0fdf0e53e0ca6ecbc840fb335c76730fce0` / `00a5a4a7b33f1c09c8df24162709b17994bad5825d92476a5f5283a3bf025c7e` |
| `O1C-0092` native source / adapter v28 / runner / config | `4119466d0412886d67edd8b11bb04d3b59abc85894f0b33c95b156c4f542e141` / `68b5c5cb0f07da89f6dd6efffcce8e35c1e332f96db861412e145c9987702d39` / `f64387655adceef585815d7d031b4d629d61f0af01e684e9ad81d17af24eb4c8` / `1c750e6b00ab9d08cc417b493dc315c4e85d22e3eeca7d9561647d4612ee69dc` |
| `O1C-0092` cross-burst / nine-axis structural audits | `2e039177892d584011acdfbe43cdb4e0af5342d9b006fe37d225a9dceb1c09d4` / `9d9b103c23e63a7bc5212ae190b744edb2dc5f9b667f873c0aa2ff5b12492462` |
| `O1C-0091` preparation manifest / source / focused tests | `e46ca7373bc3a94efc30dcd309728005e3bee8b93983dc2c396f45bd487dd458` / `f06db12a5792075d0c861f1b687a393b95e957f771cccfab2ab6cf9c30235035` / `b736d7f8327737cd35558de859798e3167e81028c9966d084b6881a21b38d6d7` |
| `O1C-0091` Page 14 / new chunk / attic union | `00a5a4a7b33f1c09c8df24162709b17994bad5825d92476a5f5283a3bf025c7e` / `75778121b2cf9277e861057eafec70a8fca649feef38d635fdfae1b2626ed3df` / `3db1ae23e3aa7b99196905f13234c2001aa75407af322eba1fc431f7a5540475` |
| `O1C-0091` live bank / state receipt / occurrence ledger / relations | `715bfbc22fa2162ec8546eed21cf609318d3c5be806092dc4fe4b07cc4d9d654` / `4e13df322e5c30b0022e4a6346ceb4db239628d317f4c9480cb81177b8ab53dd` / `a0769b0b64242ec54cb8571d42a853a5c47a19ac51c4eb59be296a681402f8c6` / `bf27c8e86c80be816940a85f875df5356334dfc83a824d5b7b3de40937601af1` |
| `O1C-0090` result / capsule artifact manifest / intent / invocation | `7089f78809de90007a4914f0cdaebeef7491d04a46871d05e8a2598e30676886` / `d4088eddb3cf671b908ebbc2d19e6e0159eac149b4b882bb21cca62635df1df0` / `ae909af9e74c6d722e5bc14da9e4c4875d2506c67afad1335aa12bc0fe9ff679` / `0dfe66b44596383fa9a26c3e51641b6097a8f15fc22cf2b8b7c226bccf32c6bc` |
| `O1C-0090` native build / executable / help stdout / help stderr | `d2f2ef2c11e7d5873fcecba727df87b441535bcc8d9eaba2f2d2e144cbbc18c2` / `1257d9b642a0eee769be90224426291908604cac7dd499635b4fdda299d71b4d` / `c44bf0cf35344c69702de8420ac02da48a8068d7f3ee2bdbed04e0128dafca68` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `O1C-0090` final bank / state receipt / emitted-clause aggregate / Page 13 | `715bfbc22fa2162ec8546eed21cf609318d3c5be806092dc4fe4b07cc4d9d654` / `4e13df322e5c30b0022e4a6346ceb4db239628d317f4c9480cb81177b8ab53dd` / `1a8392fa1097e1effef7c76ca57369a72044c7f7557b3f8f9265f9d677655a43` / `4c1b7d5a6d40fad9439d95433bcc7a60ff3e7ddc0e4542b0cf003cdf4581e546` |
| `O1C-0089` preparation manifest / source / focused tests | `467e519df281db4fc10de9223195dfedba9fd51edc93b40883f59fd3821e29ec` / `9b856cafa90ccefd1e35d1987ae097f790827f11a1d72adc86e2f3e1c4c38bac` / `86c78cf9d944116219d6f072b7422b2430a0d3eb798815b845771c91fbffd8e4` |
| `O1C-0089` Page 13 / new chunk / attic union | `4c1b7d5a6d40fad9439d95433bcc7a60ff3e7ddc0e4542b0cf003cdf4581e546` / `d02b2ca0fa8d54b11572427bdc1f450fb34fe52016ccbb197f14f0fefd2c0370` / `d4ea6d6d1bf1dfa3560aa81737914624c40c2dd9dacfb7fee38badc2aabab726` |
| `O1C-0089` live bank / state receipt / occurrence ledger | `0203de9f1732b095bf30062cb8a07b018ded829ee99f18ffbca715c653c0cc6a` / `9ecec7df26d93de464bc779b19f5ccab22588b8f809c443987e62ce6265a8eb8` / `df24ce0f39f1af309005d02876aa1c0cff09a8b0a572ffdd12f9141e7d1c999a` |
| `O1C-0088` result / capsule artifact manifest / intent / invocation | `f1f6807c99951eff9a274a882753e5d18867b56490de2f5dbd9646bf0cbe4ba0` / `8ae16f758ee4c5e1f489c7f9c5d40d2dc001037a9b215ca60f973432af953f84` / `78ec88934bd8a72fa4a8a4a6c65e71d0b0dcd428a80f424f87fa5c53c1a54568` / `23937115ee43fb8c60747713786b10015241389d60adbf8f533b4b7457f56bb2` |
| `O1C-0088` native build / executable / help stdout / help stderr | `bc5c61937799ea06b28f0c7122d2c5b916141714c19c3d12a2f8b2582c90f43f` / `518a4d73b36665ac7f6f3a54020a635426632c218736a1ab9f369f9d6cdf0ec6` / `7f892af7035b25ad9adc1edbb211709344477fb74ef0dc34485094744f5d3163` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `O1C-0088` final bank / state receipt / emitted-clause aggregate / Page 12 | `0203de9f1732b095bf30062cb8a07b018ded829ee99f18ffbca715c653c0cc6a` / `9ecec7df26d93de464bc779b19f5ccab22588b8f809c443987e62ce6265a8eb8` / `3c7b8e16ab6a08441eb80ff3705a357380cebc3697b1882791643be6934aeb38` / `44205f81322d526c1cf7b7c96f28a3baf02b6b9bcb08a04f0bab2e66651fa660` |
| `O1C-0087` preparation manifest / source / focused tests | `64427e4861507e373cc02b52b9c0f2d25d62f26cf9362af681b9bc90ef4a57b6` / `34e890989a288f0a87861f97d6626bc07f89b3cd50d6baba85205696c97df35a` / `e54e242db6155528892db545a60213813c87808a1ab2ff3f19a2580a37b4684f` |
| `O1C-0087` Page 12 / new chunk / attic union | `44205f81322d526c1cf7b7c96f28a3baf02b6b9bcb08a04f0bab2e66651fa660` / `d5338ef8314f03e0bb046c51011d0759dd732615d7f51788a306531e4adbf61c` / `b62bc9678a2e8b769a43bcbe48c19902d9cd3ee4efbe09994e804465517315d7` |
| `O1C-0087` live bank / state receipt | `658fd2856b83d1a0ff8d28e92a604c99b3843a49a589811bf9b61845959ec31f` / `e5ffda54ec91dc325abe0d87051e4045aecebd9e9d89655fc9a9b5539dafeeec` |
| `O1C-0086` result / capsule manifest / intent / invocation | `535b8fa095013d4b87cadfc5e54e62698a21ab285d92becfbba88dc9c6f0ee6e` / `d4ff926b1c2183ca2c70b499acd9e3aa00e9c6575aee43479dc6238e690953fb` / `f8e93c6d7cd3acea8ab2ded139eb2e2ee2c06187fc9546552d03782f8df42e6d` / `c8591d04a0b4e003d53a9f3f03ef874c2506669c99dc7336bdebe607e4f3531f` |
| `O1C-0086` native build / executable / help stdout / help stderr | `aa303d0ebfc3882e0ca173b96ecfe2a029d8f259794b3c29b0276220ed074bcf` / `bffdbdf3c5fd44285afb86e69e2fad2b000bada1332267a506bf96f4260360ee` / `1fa53655b0c04f63a850bb81e12699b9ea5fbc061fa9a8f2a6f3971ddcca2444` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `O1C-0086` final bank / next vault / emitted-clause aggregate / Page 11 | `658fd2856b83d1a0ff8d28e92a604c99b3843a49a589811bf9b61845959ec31f` / `bdac04a286b508d18219367143bd1f2cfc420e13315582ce04dd4ef855115209` / `91908da4a418eae4ccc2b76a8f96a221c91465de42f998ed3cf25798d2b44ac9` / `9853f06bc882bfbb6312207bc8c20e0e9ca1500e49aad14594f6d7c66b62a04d` |
| `O1C-0085` result / capsule manifest / intent / invocation | `d65fcaa76caa50905b5061b99cdf3ea10841449bdec6e9d20344e17bbe1e2ca4` / `c6f4cb50ab5e7b0e57afbe5bbaccf53106008094be824c35bb7f849a8d4be492` / `18607add506d55a3b3286b3954415a5d6a65c3760aa0fe0dedd82ec10cea3114` / `86905bcbcb91e38b903ec37320603b66133f88b98c0567c4ce6bc643cdcfb621` |
| `O1C-0085` native build / executable / help stdout / help stderr | `66117bb4029cd9050633c1527bfea5ae55c465e0ef23978e9ab9827fb0544ed1` / `b37cc3b41652ffe304c72cbfe5c473d20452703d355cb73480e0028c5da4f3d1` / `701fc730ebe8e31ea96db7c61f3a6308e4b7a602480585a661a90adf52760216` / `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `O1C-0085` final bank / next vault / emitted-clause aggregate / Page 10 | `2c0c4ccba476bc642778b68234cc497c1776d144092ea9f1aead367559f59b07` / `21c53865d86d6b9168c0260ccbf8eaa3de7a900d9577f2817ab23b9e7f4037d4` / `8a3b21b76f8d4c441c13c516e167b52356144c4a3e114267099c254f977c572e` / `bf1fd3e3938bc4125e672ee94ee599e5f21881b4fc87e2bc81e8fc57fc4d3556` |
| `O1C-0084` result / capsule manifest / intent | `4ae1238203ef10c03a1dd325242ccb59bd0f8f67c0b93fa5debd95259c7f7b96` / `811ad89955b383c4ac1303fc3f510c4169278e19cec73d465adf7a76e65cc2bf` / `89483dda835275adba37a3cbb9099c12590cf26f439913eb4d91bbd6c912d20c` |
| `O1C-0084` failed executable / native source | `1ba38064eaf0f3cc75e6c121c83f79024d84f5af50d37e9fe62cde2afc67b5ad` / `910784593a207adc763dd57518a2ea850a2db3d00a167500ae5216f1aebf76ca` |
| `O1C-0083` preparation manifest | `b8a829a642159640a10cc553c6c27e5312cae4fbda8f75975688c6d14afe7dda` |
| `O1C-0083` Page-9 projection / new chunk | `8c3b8cc33badd4aa23920caabc5ea3fc5006675d93805578b74b2b20788c8204` / `19e294822deb3b98904e9d14b944fe167cd3ff048f7d04d870c003b34cdadaf0` |
| `O1C-0083` residency / activation / occurrence / relations | `2509b084b56a28be24163b60e94d7c2a631ddacddc5469b1ab8db4bc5a7876dd` / `e1bb54ff72920f66f3e882182a7d709e7c46d4bb7694f432430e24d519fee3ad` / `b011f4c7bbda808fc78827353fe39ddec334b067f4744bd89f1a3bc31dcacb1f` / `c599e44573e5c1be1740d1bd6fe40970cf562746e9e77ee927d7021030b58e43` |
| `O1C-0083` source commit / preparation / tests / causal API / tests | `ddb9368c0a2f5cf469148c30748c416ace805225` / `a5867a8a3f4dd041820451b554d14a244264886d075299ced1332b4344f56a1a` / `8f105d8ce593dd4560d5d140bea7589aaaac5ad7e842464fcb7a9baa825ad1` / `228d298f4814508105d31658b7f529369af53a8a5fbc71d431f57ab956f9ff26` / `bd31501f56c9d486b71bdabf81502a16e70b1535b50936dfe07fb21ba700c385` |
| `O1C-0082` authoritative result | `013692cf836e594c8580734e0c95a9f0dd18ad7536c457274a1fe5684df1ad4f` |
| `O1C-0082` capsule artifact manifest | `3256a85e1095ffeaee349d3248035cb53470b1921abd58dd230e1617696134e6` |
| `O1C-0082` capsule `RUN.md` | `1997be95ccd313c8ea56ed79fcb0f3cb89df9a1af7febebfa05c934208af5d3c` |
| `O1C-0082` final priority bank | `05b8acf3ecd5423016e5d7ef7d649f790e758e3477a943fe7306280064a4c630` |
| `O1C-0082` emitted-clause aggregate | `bcc424b009ff132348d5ac73227162395853d894c68ced65f9cd6494c3c0868d` |
| `O1C-0082` zero-call common signed core | `9aa383f819d1aa4b1216937ee341aa6a773d1d3456e1ea622494ef1a4345ea06` |
| `O1C-0082` runner freeze / config / native binary | `b0cf256ef43a85bd7f16c522f1e048a139908dc8` / `715adb7db1fe87ad1f77846a7ca7e7cc3e3a5ad1b449444a54191f0d57919f6b` / `81dfe72f7ecf012db1bd31657bd1447384c24c616adf372b673a012b958027ee` |
| `O1C-0081` canonical census JSON | `666854f8ba323fcbf100d86457fbc4eaa3cb3b6bab12d9e47982f4b28a86a389` |
| `O1C-0081` human report | `a9aff43a282411ff46fd660419b0ef8304f70db955880c930967a5f79f200f97` |
| `O1C-0081` capsule artifact manifest | `f0ef6f75fd945958ce7e57113d9a95b177b90085e9fb3813add968af0e49e052` |
| `O1C-0081` analyzer / focused tests | `f5bec5ac7d20bec4a9a27fbee49c04c9344a0a0bbd1aa9f178ae47766906926b` / `ebe662e264d08eb16385bfc2a496107ce73b719548fa4549ef536512bba76b6d` |
| `O1C-0080` capsule artifact manifest | `400b79b01ed54addbd99db53b2cf5ad36afd388a18d1435dcd7ef850c8532c44` |
| `O1C-0080` authoritative result | `e2ceb375c2fb83469db8eb537459b223d8e7f63e4bb58882882f8cdd8bdb22a5` |
| `O1C-0080` capsule `RUN.md` | `8e71c9e17959e831b32804dc1535a2cca44dbb4fc050023de62ccfb678a4f99c` |
| `O1C-0080` source / execution freeze | `0c18e064ae792ee719db34ff702f249994f4aab4` / `9469c988375673c901be453e199078ad61c42c1c` |
| `O1C-0080` full probe trace | `c6f6c2a9ecf17bdd8f74891f5ffc7fba7f9658c4c95310d0c2f00f8b65093f5c` |
| `O1C-0080` production native binary | `28842de5764f472b1c04111f2200085889971b16405522b041a4ea4a38bf8597` |
| `O1C-0079` capsule artifact manifest | `f7cd0de5ba58a59de913db88ba3e9ce2ae1b486a4e922700f65dff3aa5d39475` |
| `O1C-0079` immutable raw result | `ce68d10eed83d9a0d90518c579f4e1841cd8a6791e4cd975d0d27a64bcc6251e` |
| `O1C-0079` zero-call erratum | `b5c2465a532486aaf68a6a622f2312de29ec8a52ea6cea70c9d9c36f19985fa9` |
| `O1C-0079` native gzip / uncompressed | `ec75d6c336d9dbfeb243f9992f624c8c3a71cdb0b1322bc0a713076911aa0f65` / `acda128d4a4ebc32376de7fce3ef40de72e20539befebe56eaea4276a43fd283` |
| `O1C-0079` ownership gzip / uncompressed | `6403d8a674a5c563eb8e30fdcaabb5745122654a234dd1cb0b2ef77f90de34e3` / `87e6476486fa02624fab9b6b6f84c00dded60fbcefef871475201439849d4a0b` |
| `O1C-0079` execution / corrected validator commits | `8b058cbfe62d93d0263a275f4081982f382a4355` / `665ea8260ae7127baabc83af2fe208080f6f58f9` |
| Provisional `O1C-0080` Page 7 / selection order | `92b6e547e143cdaf2f28fe731fd356bc69806926ee569205d6def432144258ff` / `776819396914179fe1a0ae9b443a6c0775e32c70bf36658b6dfe7043002dc723` |
| `O1C-0078` capsule artifact manifest | `5d358863162a64f27d215fc4b91258c73194d2458f89d9dd7495bb1e05e50a69` |
| `O1C-0078` authoritative result | `f72821443ed7e7dd80698a39288ff31f9c8f52a120bb745e713e3b23b1822fed` |
| `O1C-0078` source freeze / execution | `ced7e5917194362b84d44625f7f9f6484bb555ad` / `2840824b2aa482f30dfbd39060c200994fc09957` |
| `O1C-0078` consumed Page 5 | `07c73013705898e228a05b0578b0f8090a6f094c427dbd8f32d856467b08e208` |
| `O1C-0077` capsule artifact manifest | `6b8526c5eaa2c318d4eef1e8c4dc87e744307c95f30699a90e4444021d2dbece` |
| `O1C-0077` authoritative result | `8b87d7cdc39f6380a887b2e45d4879544ff88cd7c53e22f44876e46c334cf103` |
| `O1C-0077` source freeze / execution | `d4f9b3aa066b22a38ead63d83cbb76b4ead673de` / `8eba8614fc9d19ef893a0e7f093737ed6b23dc68` |
| `O1C-0077` fresh Page 5 | `07c73013705898e228a05b0578b0f8090a6f094c427dbd8f32d856467b08e208` |
| `O1C-0076` capsule artifact manifest | `875655a95a30a4f0df01e130a074b0b6a82b98c683575818ad5110cc6a6f1366` |
| `O1C-0076` authoritative result | `9459f80444b2dc196251623dfc1f59f014e6593b3b5cd7d8bbaaa5c62f0b671e` |
| `O1C-0076` source/execution | `f78424e92b1035a07a70350f0ad5666f2c9459e4` |
| `O1C-0076` fresh Page 4 | `b57e3091df7eca20137f4c63e3bc125aa8978c2ff183a7396de3a2a4a79acf33` |
| `O1C-0075` capsule artifact manifest | `3a421ee236af5afe46011314d74c25b726a2e7f35e9963ae8d4a862e070327f9` |
| `O1C-0075` authoritative result | `1307be5e1c140f27ec76873a212785f7dae9b5dd986ca8f953e94809e31639c9` |
| `O1C-0075` source/execution | `1b30cc06b3ab28d94df773cc854a7814af9fb210` |
| `O1C-0075` Page 1 / Page 2 / final next page | `82b1512a393f9d595a1207253e2b623ee8ece9bd2f5b92f8283857c3dd9b2911` / `db3acd5e6b7eb27529fd141a99865623530258f3aa2f7db6e84f03f16ecf4f0f` / `5b459ea4a10bcb8183e5aaf1e93a91e0e7e4bfc89c58b3e65efaf8d4838c8d91` |
| `O1C-0074` capsule artifact manifest | `7a3f272268296005c5c6e532d377eb100244f38e941a102876abbfd732a8049b` |
| `O1C-0074` authoritative result | `b6bc2895459e3256fa4c857b67bd786b36d80ab5018a9c73709a2096cd169127` |
| `O1C-0074` source/execution | `a5f2ad130e2e13c39a5e888f927d86d5fdd68d78` |
| `O1C-0074` final active projection | `78696f2b662beda4b371aa547350cc66b2105bc4dcaf0b982af2d1279e3012ed` |
| `O1C-0071` capsule artifact manifest | `c7bbbd9d7ad0d37b80b956a3ad8141254a460ddf763ae84109a067e0343294d9` |
| `O1C-0071` authoritative result | `84ffbe35ae83266dd4993ad70b6dc988f4a13a8595861c23f36f0d610334cb41` |
| `O1C-0071` source freeze | `66400bc6cc76653fb0a4b2c5bd64af498f4a49d3` |
| `O1C-0071` tail-cascade analysis | `8172db9a9d8265f61a1b1191682db06f879939d99271b0f5ba96108f7ccb8259` |
| `O1C-0071` ranked order | `26c0063f4eed586ef67535cccabacc07d945587a603cbb56dbb3b2225a32a2f5` |
| `O1C-0071` rank table | `d3a007ebee7c515289d33be30757f769b2c1fde618fb5c6c312ea9f3509380ae` |
| `O1C-0071` reader spec | `974d0f915ef827ecaa453f795a649f78b72bd38be7f413c8eb2c104de58e4543` |
| `O1C-0072` capsule artifact manifest | `83bbc2438fc33e3a61fdf5b23b589574c6a12cfaefd9fc2f0e7c4c4e84b521f8` |
| `O1C-0072` authoritative result | `e441a32de808ee33e2245ea69af4e6ad6f246311e5a410b0cbab4a63dbd165d8` |
| `O1C-0072` source freeze | `bf1ffaad30ac276c2fcc3b332207c5933bf96443` |
| `O1C-0073` capsule artifact manifest | `ad2791ff4ae09e9426878be4ba2f3b55eb77c85f46308c7a506d0dc96111317d` |
| `O1C-0073` authoritative result | `43fb980b50fef20f9bc4bdcfd2ecd6e0f1f7df3bcee9297b0005bb55e4ea0cdc` |
| `O1C-0073` source freeze | `a1a447f47b4e7bec833f1148330573fefa8e3119` |
| `O1C-0070` capsule manifest | `ca5e0dfc724dc541b5311e2fc1453fc017f4ccd562d510aad341a53188d194c2` |
| `O1C-0070` authoritative result | `778d2b91935ff2ae663ea706e5b7b66c8cfed2f02007ba8359e8c1cb7ff45cd7` |
| `O1C-0070` source freeze | `c5ad5c40f0ac84f65d281cf2366d2ca6b6c49a52` |
| `O1C-0070` truth-free target-specific vault-phase analysis | `af28f9639b4dec9e861fc250d9cf43cd81c10ddfe19e88256dbebeb72135c53d` |
| `O1C-0070` signed 256-coordinate phase field | `5d7fd1cfca56c1ab29f9e1490d28e16d3f5def611dad2f52c4ea4015678605fe` |
| `O1C-0070` phase rule/spec | `3dba50d3a376c2c025e2edbcc47215f19610547ad5bd6260221c82a1641df075` |
| `O1C-0069` capsule manifest | `2a78e568f0be7eafad4d117cd84aeadd0d495d19296d8ba85676496219377cb8` |
| `O1C-0069` authoritative result | `43512370d7243d57bb3ffaed445ee9196315e350d3ee1169ee0c0d8ad94ba89b` |
| `O1C-0069` source freeze | `d6dfc06f3e7d6dfcc29d696829927b132bad23aa` |
| `O1C-0068` capsule manifest | `dd0236774c1352238cce86458a8f01380aa32dc538dbe80a3c1744b0f126a745` |
| `O1C-0068` authoritative result | `d494887d2be96516211acf09ff8852a88a44576044723223b9057942fd7aea80` |
| `O1C-0068` source freeze | `8446414d73e871de829c182ca4cd5b500e4d9d14` |
| `O1C-0067` capsule manifest | `2562db062186fb5168e66c69943af83ba19a151bdc17489111a15dbb114f9341` |
| `O1C-0067` authoritative result | `c01ffe69198e997c6d3798e0b9f3190065bd7b58ec3ab1ba67a66a7ccd799f1f` |
| `O1C-0067` source freeze | `865634458ef3f5b01a5881208eb028404b96f135` |
| `O1C-0058` capsule manifest | `9367abdae4b8514eec3c9518c8cfc54f9b8a34ce45ec4ebc5c009280507b3b06` |
| `O1C-0058` authoritative result | `1ff36f9479b397f50c9421a7c0ba406df308ab8c9989d2e039e0874a1acbcb64` |
| `O1C-0058` original RUN.md | `05eadbcaef8db7003be3bd5a7144969a659cc2be52ffbc1c32e90d7dc1ed97f0` |
| `O1C-0058` science source | `09cc48b9d61b4cccbeaa7cf038404ac4f2a3b15a` |
| `O1C-0058` terminal recovery source | `d9d1a851f873ecd0afc33236adac52b8866ccb1f` |
| `O1C-0057` capsule manifest | `008b985868b18160711be70cc9fa2a7697d5888c5515702caef72228ea2a742e` |
| `O1C-0057` authoritative result | `bae7899503ec0d349dd7da51ebaca3cef2982c4e53d1ca560adcffe7bff47971` |
| `O1C-0057` source freeze | `ba44cbd064499b68e665aade71d15dca0c672b71` |
| `O1C-0056` capsule manifest | `ba7f92ebd96cc7879b2d3321be905ffb5b0ec52563fa0dcda08c821066f1dfac` |
| `O1C-0056` authoritative result | `f2dda492e7c6af7d0cea12a9aeb33ae5da7b08d8e4e352c18b695f9683a48740` |
| `O1C-0056` source freeze | `9de519a973595b76f8a2ef512a5edc518499901a` |
| `O1C-0055` capsule manifest | `7559c3fbf4a327356c6c04d9cf266b366bf8760092218dbcfa5cb2f5254c9729` |
| `O1C-0055` authoritative result | `569b9770a690357b64dcfc44bce79b1a7eedb1f9688e5c03ad6f185b50adc9b8` |
| `O1C-0055` source freeze | `8d7aa3d6053356ab7c5b95661df6548697505959` |
| `O1C-0054` capsule manifest | `442d6659e93d67c86d118373313bd624a37ace49089b1765f01a874aa7e808fc` |
| `O1C-0054` authoritative result | `91aa42c2b036a5709f0f093e091c017c568aea459098dd238800cea87d9c32d5` |
| `O1C-0054` source freeze | `2a63a749b5d0f92280a750ca79218ab841f2037a` |
| `O1C-0053` authoritative result | `ab616087ec4aaf5862dbda0b0139146ea845b9a1cbe3cff0881e9a596e00f16a` |
| `O1C-0053` source freeze | `0b89887f961f50fced087a987a6a2c4fb2122b18` |
| `O1C-0052` capsule manifest | `0a4113226727dd3caed1b5490a65003ead633d028cd15156fab6367aed719f32` |
| `O1C-0052` authoritative result | `7ef0f0416ef9d884c2041d8e6396291f4b3991e9cc5e485d2a6aa3cd36bea8de` |
| `O1C-0052` source freeze | `b32608d5cebbd547582a6dc8c371482e191e08a5` |
| `APPLE-VIEW-0007` scientific payload | `d6ae5f022ee5172a87660c9721839b0c880b83dc82a60e430ac052be05ba440a` |
| `APPLE-VIEW-0007` result | `c7c4355097b4f8e334f2700eab169e60c8c95d505cb1b17d2d529f77cbb3f533` |
| `APPLE-VIEW-0006` scientific payload | `7144a093c05cb3f834450a93160d9419688bdd9c8d72543340eb3eb5c4f51665` |
| `APPLE-VIEW-0006` result | `c44a6e2aecd6240c8789c1fca7975372ce8975d4554b247cb4d4ffd1cd0f677c` |
| `APPLE-VIEW-0003` scientific payload | `db62ceaa6de7568abfbda2d3abcb8ca56e99ea72a91141a17594774d3ec080d5` |
| `APPLE-VIEW-0003` result | `db8f803174f80df64639b343cf3e7906efd2cab8709e99a94c182c86d6ab8293` |
| `O1C-0048` source freeze | `72d7a9b14cba31bc7033490994c8da1580d6a027` |
| `O1C-0048` canonical config | `e5a9c1f5f6c68ee16f4f3313b6521763cab1f3f2ee6abca80e0b6b53815ff679` |
| `O1C-0048` runner source | `c1d6f63a2cee8535cd79debd363d8c1c155387bf39b320ceee2e7ff27d69a85d` |
| `O1C-0048` attacker freeze | `5069eb94d31be393ca4324477073fe54fd303764182603f18733c517529327c3` |
| `O1C-0048` formal result | `eb5ffc29dbadb0f3722204425309d16b6befe82ea5aabc1075226f856d599663` |
| `O1C-0048` capsule manifest | `bfb086fc000037b03b0c8fcbbe4aa83f4555e95ffc49bd577faf55266f8462f6` |
| `APPLE-VIEW-0002` result | `680182ea0880fccd8e5e682ccc43a6840b79ffc50e39768fdb2c1d97eea2a3c8` |
| `O1C-0047` source freeze | `0a34020cb1f3cd88929d55811c9b2b48fa247f7c` |
| `O1C-0047` canonical config | `c83fc9b8e35bb1fd6756ce45288583f328ce45c211cb9ddd21dc922abf9c907d` |
| `O1C-0047` runner source | `b4bfc452bde957e80985fce76eb2813ea5ffee371cdd26379cec9d6f0e19667f` |
| `O1C-0047` formal result | `91709eb6c7a0f378e8ef0046a81d4211a428d75fa6636553c218c023cab3380d` |
| `O1C-0047` capsule manifest | `2c4bbb4986b175e84748da9c2bf24f65aecff5e3ff0a3d95e3b0ee2bbd2bf117` |
| `O1C-0046` source freeze | `b0f8bcbd38fd5eb93d25712c1fd92fbeea5d18ae` |
| `O1C-0046` canonical config | `850693f456c146be6dfd10b4beca783acd46482c52047b21d331c4d62c87b2b9` |
| `O1C-0046` runner source | `c1dc705599f5c5544531caa24d4a69b6283c489f641625ad79bded819e46373a` |
| `O1C-0046` attacker freeze | `7dd7656728b70346d37796d1fc0cf8fc2d15f8760061fa5bd31187063bb9e308` |
| `O1C-0046` formal result | `0f2ffeb436114a35aabf2d4dea7f5fe3ab7bdc2c37665539b1df97ee14fd562b` |
| `O1C-0046` capsule manifest | `54ddd2f32ca76708a1530be3cbfd1ade8d420ee324cb2bd68114035d674620ec` |
| `O1C-0045` source freeze | `d3b927b6f9ff65b9520aa4c2631d5106fa592b70` |
| `O1C-0045` canonical config | `1cb62f0d746c86b1fa3c7ff1fb29546ad0222601af669e7745b72c69b8d67984` |
| `O1C-0045` runner source | `a2212c716775ef4af933f8a9ccee6693578dd6d5bfb5920707cb8f88f01a14e2` |
| `O1C-0045` attacker freeze | `df198262ee632496c855496e1d327b3717ad74ef346e17d1eda2f77ee5f7fbb2` |
| `O1C-0045` formal result | `fb35fab89c293e229c3adaf1c63de4274b29d5f84e1892baf410cf715b71d779` |
| `O1C-0045` capsule manifest | `dace5023b25b8a2fbe6d52f0eee239cecca32154f4bfcba712218899b5c67c63` |
| `O1C-0040` source freeze | `284f7f272611e926ea50bd310feba7bca758995b` |
| `O1C-0040` canonical config | `f76560431d38de051386fc0d233e399789e82ff848f127c6108bb26bdf1e9abc` |
| `O1C-0040` runner source | `22af4fc7aa270fa7d195de0723129e6e53e61ab732a2a4a563a569f6fb8d1bc8` |
| `O1C-0040` score freeze | `8662b53d75e4bb7849e5302a8f3b2a878ac75eff9810dee6910b4d3305d047da` |
| `O1C-0040` formal result | `941d7fe9b7bf52f223ad0c3571248dbd739bd3233aa981e3c6f1b114bed95b7d` |
| `O1C-0040` capsule manifest | `58f9350eafa2e0a842a00aecf7e32ea4d12f52e52af2f48b3c2c1ff8e247883f` |
| `O1C-0039` source freeze | `fdd0874fb499e9f4a6ac1e5a652a784e0937e044` |
| `O1C-0039` canonical config | `c151c3aea89b1834085db6f2b0c45692371d331c50e8c00a61b8c322eed99ca4` |
| `O1C-0039` runner source | `5a40d23545982feafbf37200168e9860b4e5b743d87266e343786e34c3671947` |
| `O1C-0039` relation field source | `24f16ad1dbf255c74bd62e5e4669a6895ee427f7b630a48248f2d00e9dafddd1` |
| `O1C-0039` native factor adapter | `687fa973a066053c841efe0405feceddab50189cc2ffc4431c8bfab34424c941` |
| `O1C-0039` attacker freeze | `a8ed2b3d7acdce935b07c052a05f64d7ad3e288e7b3707c706f2d56fdaaefb14` |
| `O1C-0039` formal result | `f1c6860f59db4fd5c1aca2123ac23c69b5f4f01e99d05ff53a2144f3fa594b87` |
| `O1C-0039` capsule manifest | `1bda99959ca5367a16e92d7c579d2f24e3b1216852ad04b2e1061b2b9f21898f` |
| `O1C-0038` source freeze | `1596c3eb9467124e1ba7e6c218277d0a7a1abebe` |
| `O1C-0038` canonical config | `b14b5948cbfd5530e05d737137e4befeb539de1f1b4a77a07a71b854a7dac0b5` |
| `O1C-0038` runner source | `d5876cd3438092b31f451220ebb4e12e68368536d59281c500a57b64a155e314` |
| `O1C-0038` formal result | `35199c4820bcd3c792d6bc902815a20eb93a7c23c5275056a39d881af506fcf1` |
| `O1C-0038` capsule manifest | `78798e6d1f0c1078482c09a2cb48df041e14bf8238c4e54f0d6843315c3f538e` |
| `O1C-0037` source freeze | `ae0bcd339f4cfef42bda10c7d345bc34b4750753` |
| `O1C-0037` canonical config | `180aac72cf5e6130749052fb11259006e8da007e33d82092583f8f408c7e0c8c` |
| `O1C-0037` runner source | `a4c74b7efb4f432b3f43b61d1ea7cb8976d728b95e9cb5be4b678f0ab5eb361c` |
| `O1C-0037` native adapter | `384870ffa73bf8b5fa404742669218c7d93918018507595c042d73d54a08eca9` |
| `O1C-0037` formal result | `4adcc63361e4d7376d3fa7413c7857a551627ff89dc9d3deb9f91b3a39c209b3` |
| `O1C-0037` capsule manifest | `1f3532e68fa15c4b1ced1e6456409f69b7f791c8f1def45f048b76049af0343a` |
| `O1C-0030` source freeze | `e7c1bf551f2abf3c00a82c46d48b021452dfd417` |
| `O1C-0030` config freeze commit | `3b2813845f9015b457eec74bcb53cf62fa15ec2d` |
| `O1C-0030` canonical config | `1ae60b05b12934fcd6d4e89aafc8b2f1bc0f2bbd940da1fe19f26d1a626768c0` |
| `O1C-0030` core source | `b13f509f00e52213deed5a55d74efe80d406f3771d6e40d82d4f8cb7db0920ef` |
| `O1C-0030` runner source | `07261a930154805dca693090fbce9a6049a6b2670e4da1581a0c899decdc4b03` |
| `O1C-0030` capsule manifest | `ed6ef945e0e05ebf3199b3526c71d70da8402cc07bd8d7c4ec6c66bed483b04e` |
| `O1C-0030` formal result | `d1aa33be2852f83e923fb29dd4b13ebd3340e466b624bf4fc5efe17ea2f73715` |
| `O1C-0030` feature freeze | `b258643338b126666ce7b6b3c861ae56cc93166552a47f890a4e2aa39d9141b0` |
| `O1C-0030` prediction freeze | `b442962f32498b706c7f1e624eda120e54ae6c76bafcd59356533a2451ae1943` |
| `O1C-0030` artifact index | `b0ed9e764544bb2856fc3e8a18b76ba39d4c1ea88c64f83da466d65f6bc98eca` |
| `O1C-0029` source freeze | `22d417ca73c73af59c8043c456c5475ed57f66a3` |
| `O1C-0029` canonical config | `86a34d70d714333adfd72ec9b6100ab475c872afffa7fcf707f401b7eac7d98f` |
| `O1C-0029` runner source | `747431b7c2f7dfa1fcf81aecbf58cc6f519db72cf81dcec22dbc2192ba9b6f72` |
| `O1C-0029` runtime closure | `dd9675a9017ed9be240dee0d50f195cbd938cbb6044c29851e736cdeeb6ba3ec` |
| `O1C-0028` source freeze | `17c02dfdbf56de6a81ae34700b258815bf0b7f88` |
| `O1C-0028` canonical config | `7d3f547032c11cfcf879ad97406c946a68e101762279047bfeb81897d0a19a48` |
| `O1C-0028` V2 basis | `75b0c13e830c2bf586c0df5fd180eb84ff0d7676b2f28759cc3ce0e3c4f579f6` |
| `O1C-0028` capsule manifest | `aab7484b36b4a7c6e59ad556d41f44fbb88477b2f3f1f45270c0685e7a16ce09` |
| `O1C-0028` internal result commitment | `ed3517f215be1c06e7b10882f2eeb6d494ab1f75916f9979edd04729c76abc6e` |
| `O1C-0028` result artifact | `8c6f845c9ac7a604bca51d3b07bcd648f1e7a0810f7d5c149f1cffd462a3ac1e` |
| `O1C-0028` primary V2 state | `02837fe664dc8b75b4dc651fc4d5fd6981b4c9a2653d4040c276fbe124047abe` |
| `O1C-0027` source freeze | `f47a6dacd54a7d9c93bc41c0ee08902bf855e85d` |
| `O1C-0027` canonical config | `6fab58bb10101067eecaa7c206f66e0b0463e9032bee6a3aeb7605778993747b` |
| `O1C-0027` state core source | `06d338e890a466d7723d60cbb56a63e069cc99f5cc25ecd9916fa4c0072a75c3` |
| `O1C-0027` runner source | `41f38290a2ab6595fa633934d39c59188f7944a83df67c0e402eb3c27d743872` |
| `O1C-0027` capsule manifest | `1361823ceb8711090b4773fd8409ced7123e490b71c30a2a9e41c5ec205c2023` |
| `O1C-0027` internal result commitment | `6041fbb157cb96c98a988da60b0a88f958507b3c5d0e1b5cd8ebe2733280a568` |
| `O1C-0027` result artifact | `a52f8d94a0202d9df508daedc812d3efb6d88c4bbfe3e30bd4e6ea04f376291c` |
| `O1C-0027` primary/rechunk state | `9d3cf08570f64a31eac9723b10105d5948e5898a2da6ee1b9543d3f10e1046e1` |
| `O1C-0026` formal runner source freeze | `7855492ac754f156d5de9bbea65fd2b6cf1910f9` |
| `O1C-0026` formal config | `17df7a8a1cc3100c13ef86d4d355783b97382700b6d68fcf045362183131efb4` |
| `O1C-0026` formal runner source | `0e3ae438b9df8189a2042dc1a78db1a734350ebab64de2764e2ec4c773ff1ddf` |
| `O1C-0026` proxy-v2 mechanism freeze | `0af57fbeb6beaf69be66e64c3f0981227f829fd7` |
| `O1C-0026` projection policy | `2e2c1e56d4a9db94a575337a74e6523fe300f05bc5a2b21228ecfd151f808a7f` |
| `O1C-0026` proxy source | `a9da57e829f1bb9e1eca326aa559931f717d71241c811e178b8bd233a83e6003` |
| `O1C-0026` structural probe JSON | `8abb3f886c2b0464cf6ef95fba410a0e7b68c17f0dce153721003f716c21aa5a` |
| `O1C-0022` frozen config | `ea313fd6bb80384e4ef73e4a72f3705c79b2a98ad5a69552d043657b56f1a10d` |
| `O1C-0022` bridge core source | `82b8f1724ce5c6e348aeb1e100340276bb84c842b9429203f0d2bef25e2cbb55` |
| `O1C-0022` runner source | `6fb6e639a1e17eedc0c974cd629c3cd55b788eb2fcfe73c543bc5b00cccde913` |
| `O1C-0022` native O1-O bridge source | `01df7ee111dc453b278ff968fe8f1d064bb078f35d4bd09389d17db749ddb6a1` |
| `O1C-0022` handcrafted diagnostic | `7d2dcc6d25f9a296e45b4e2febed60fcb4a56f05e540e9a5a3cfeddd9fcc59fc` |
| `O1C-0020` capsule manifest | `8380a3a1bbf826e62fbaa99f25e0ea1ba41f7020c101238b867ac99201077c59` |
| `O1C-0020` internal result commitment | `6c12a0fcb9e0b58a86b8bea340ea475294b530372c9a9a28ddaa62724cab8cb5` |
| `O1C-0020` result artifact | `be669301675432fc261ef9a77c78b60140993644c043a7745422ed860f00b97a` |
| `O1C-0020` canonical config | `2bd6509696986bf0f77e5b7aef9bbfa843deb85b1ed4a8140f93a60f1e2ae24d` |
| `O1C-0020` gate freeze | `0b027d4f0cd078fd775e8e20b8793b92231ad014205fb3ae644bbb24208ccfd0` |
| `O1C-0020` prediction freeze | `f898ef2fdff2180f1d7d66d53bf295d439761b0d13c7ba2f8072a3251d1d1523` |
| `O1C-0020` primary slow state | `853d8e643228924969d4488b6a0925c27eba2f9cf298575b58dcb9bdf6b4e5dd` |
| `O1C-0018` capsule manifest | `fcbf43c99994c0debe5b39bb3e734ea1d1e23ba58e89b10ff2bb7e23886493fb` |
| `O1C-0018` internal result commitment | `db92bd86849ff93e0f9b935a72f64f1b4bd46b134747c913ee82e5d772ac11c9` |
| `O1C-0018` result artifact | `a8e5940edc5887e404725c98631df89e1f91963abd47d1fa51263fc681e9df4d` |
| `O1C-0018` canonical config | `fd539d2a2461f879ebdbcad2c29f3c6de7c514385fece2ef1bf8ddb06707056a` |
| `O1C-0018` prediction freeze | `529356d380baec494ddfe0710e8b9cf0f85308c50b2913600e4c39b9a041c30e` |
| `O1C-0018` learning freeze | `09043f7dec8eb916baff3879706111add83f1c4337f321e01842bc351fc2564a` |
| `O1C-0018` primary slow state | `de7030eab45e7e88770d4789183e0ca604ecf943302d6c3e8b792f0a316c035c` |
| `O1C-0018` shifted slow state | `bc71d80b9f98feaf9c5f1ffe9244384f8fdd8775359b27fe62bc60076098f8b7` |
| `O1C-0017` capsule manifest | `59f1f59b4e24545391cb06cd2bee395285d4385c893af36d18def28bcb3858fd` |
| `O1C-0017` internal result commitment | `609014695bc3013bb971d7d05b682d18797af5c9d9cd31561cdc41de120ff28c` |
| `O1C-0017` prediction freeze | `a2f5a8ba939bdedf9fdce4bb1e0dabac9fc3ac850a3b9e249b9b2f1d3abafba7` |
| `O1C-0017` primary slow state | `481f8177a1d4cca0efc7a96daf09dbfa9615fcbeca5106845b976985c353c477` |
| `O1C-0017` representative fast state | `51c99f3a8a273863329f524b36909c24cdc1237ec17b8dc361ab6c54533f35bb` |
| `O1C-0017` canonical config | `6bab5437954da6b26e4db0ac3b0a5a613b0a3180c4a406500264615ff908971b` |
| `O1C-0016` capsule manifest | `fd0469885ee436414f94d708006cc40d86fc730d25b618167c7d664b3fe195ea` |
| `O1C-0016` internal result commitment | `6146dbfe10e1add60fe5d16f133c5b1acdced42bcf2249561926d26ee0e11652` |
| `O1C-0016` canonical config | `054e8b05c7824cf4c47f509d6a4977e3feac7e5df5ce006f55948b93554daaa6` |
| `O1C-0015` failed capsule manifest | `326bc30a1499f6479d306df43b17ec390c020832bb5d1816fa8ab9f7f9660314` |
| `O1C-0015` prediction set | `f2958da162a2dca74f2c5dd62ccb45f3d764be7c8f71200ee3afba8409a62116` |
| `O1C-0014` capsule manifest | `741718cbc6b63de24f4d9c89cd2aedc8e9779a0ebb38adc4d40666e97ce24bcf` |
| `O1C-0014` internal result commitment | `ecc06b011a95f6ceeec08641b68e1105511cf714cc250f9fe3b62e66c2af4c4a` |
| `O1C-0014` evaluation commitment | `69a3142f56b08f60890b4849ab9d71d4a68aecb4ad5db3a0f24b304cf041b6ef` |
| `O1C-0014` protocol freeze | `3664e586a30daa758f719bb918e64938690cf5aa47daaf6aa3a027720ca9c2b9` |
| `O1C-0014` prediction set | `5b5912420948fef68b4be4a4fb171c5927286e0c9e6acfb9d1c0f48d3302a683` |
| `O1C-0014` coordinate stability | `6fc66caf0ff3e26938e25f4e6cde15b2a58943c10dbd1cb482f32b06223d3364` |
| `O1C-0013` capsule manifest | `a0d4df5c01f7de3c65a429f9589e46d784f802bc1f8e0aa90dffb011be46922c` |
| `O1C-0013` internal result commitment | `a70610d3d589e97048c6045747c0821e5669c5dc89e420df79b0fca43476d4cd` |
| `O1C-0013` sealed evaluation | `11d3cdfffb6cb078f7d8a54e56ff827d3c9a4237df32632274c2176e7e5efa38` |
| `O1C-0013` primary frozen reader | `796e79ec932b990a59ecbc34216c4878b9279bae3bb136fe0832e580bcb2e9f8` |
| `O1C-0013` reader freeze receipt | `2d96c4582076818d1d101a10527535de8ed5be1f2e928658a14427043645a5e5` |
| `O1C-0012` capsule manifest | `a28acc299d2ed42b7f4eba14e653cd8d0c3f09347658fcb65d49936e0a255556` |
| `O1C-0012` internal result commitment | `33184e9245f4e31e56f16c9f8cfaa21e18849279058b278959cdb2c8acc54bd7` |
| `O1C-0012` bounded state | `aea9d4c0bd88d2c8480fb51b98d5524bc8c6fc319dd612c9dc345aa03035b664` |
| `O1C-0012` paired event stream | `b52bf4cce10f69672077f4b6b0d8496cfe0c633aac5ae0ce43502d2e9d5b26b1` |
| `O1C-0012` public baseline | `3061939c1ea041b73d82ada74b71c3265cb2a90b4cb1904030f178807844eaaf` |
| `O1C-0012` bit-173 sentinel pair | `3631a4e16ea5a7fde6dc3c096db89ab595494cf44e4e6fea0ae315cc8a60817c` |
| `O1C-0012` known-key diagnostic artifact | `35bbcc55dd1151a9cec1d7980a6126cd8c4b9f1f60a22acfa83cc7380257af73` |
| `O1C-0011` capsule manifest | `b7a07e6461805946897adbfb90da9e9f55ff1074e9aa1343f602eecb0645b7b4` |
| `O1C-0011` internal result commitment | `6c4fd7becd5307d60b30e16ea1fae8d3f4739b06c888204d638950c94b53adfe` |
| `O1C-0011` exact CNF template | `c293d36cab270b28ab2e89c073227fd50b75a6b357b9994d27c3acf7c01a0d52` |
| `O1C-0011` causal map commitment | `13c0dd32b1c0eec0b9b95e9c7c0f2a8390b8be6f98bd59e3b7d021c23762bfaf` |
| `O1C-0011` public attacker instance | `dde6a2791726e148c99064ec71f746fb8803e5d0f6b1996dd8b238c9c9b0a2a0` |
| `O1C-0011` bit-173 assumption-0 instance | `758c463982ce6222bf6dab9d130fc1c18a34fb2bf48d1f004d851ca46c9de003` |
| `O1C-0011` bit-173 assumption-1 instance | `10717d9dadd4aa60d04ea4e38ffb95d34be0867c2424a501e01c224a1b930e5d` |
| `O1C-0010` capsule manifest | `a87b7a9fb799d667e9d2e670f759ca4f389aac2be9cb932c3f308ab669f4ab7c` |
| `O1C-0010` internal result commitment | `76069cf7e25e194feee027d4e4a1e2cca0fed47ae4ec84fbaa9ff966845e3bc9` |
| `O1C-0010` pre-reveal prediction blob | `4643e0e849178014ede98e355037829158ca2eadc9b404671a8f64d6904e2dee` |
| `O1C-0010` prediction index | `2224ab10e3b3362ab374c4d5d90b7f19a697c9aca4cbfe094864e90d5a5313ca` |
| `O1C-0010` frozen protocol | `75d90a63501ca4c6671170b7b9ffb039f2c6e713279b63a2073f26d15d20e419` |
| `O1C-0010` publication root | `cb9868cce5fb79b2b7690e90e7047681b765a28c9f3507255dd419efb9b97b63` |
| `O1C-0010` reveal root | `203804994ae7dcae7eac6459a762911d9b7a550829762098b560de0057183fac` |
| `O1C-0009` capsule manifest | `f31d7672921dc0c2ec684cf8c5247a3ff2386fbea316c2eab98072cd22fb29d2` |
| `O1C-0009` internal result commitment | `40276d71516d4d150b02cc8235c08d00fb8ceb28daf64d1316826b38fd094bf9` |
| `O1C-0009` report artifact | `e007dd7964269036c427be53e9563a4bc450955cafecbd0b8ae2f6a9db064332` |
| `O1C-0009` pre-reveal prediction blob | `8431b3c19a697ce0d48e66d29b199ec6d199670870d40231564c9516e3c34ad2` |
| `O1C-0009` frozen calibration selection | `8e938893dcda020cadb5aa3d3cde0efc43cfe9cd6d34879ca00eb4538dd4d24d` |
| `O1C-0008` capsule manifest | `50cd1dcd83034d69aafd2e7890d62b9f2c25b6e65c5a929d3119027a71105449` |
| `O1C-0008` deterministic foundation result | `14bfa1dd9e4593cac223a779562ff8b591bf88c485486814be62e6f73baa79a2` |
| `O1C-0008` deployment contrast set | `ab28ca614b27c20e71acc7815a9daff33c8ec20c4d331496dad45fb1fa6e7496` |
| `O1C-0008` teacher-label set | `b1f467e44cbaca82ff1e6aa031148cab2268ba7565bf897095d381000a05fb8e` |
| `O1C-0007` capsule manifest | `2900adafb938ba470ae595b21895a0035a77621a667e04abacf1fd8d5654f3c1` |
| `O1C-0007` deterministic report artifact | `868f339b22e6b1bddbde944dffcebd22ad8f94287b829cd65d85670d4de2dec5` |
| `O1C-0007` internal deterministic report commitment | `c371ce0b100684b518c1e9094547f2acdb869c3a9aac660408058acc48ccdfe7` |
| `O1C-0007` 672-order blob | `2ed242ba8582798cd23618be18a230cecabe27c9aed2546f5a88814117f86949` |
| `O1C-0007` frozen future template artifact | `836d6f0b01a7b86d50b0b5f81eaaaef1df235dfa45804b2a5ccc2a18d24775fd` |
| `O1C-0007` internal future-template commitment | `39cd8db1f10e6366cc26cbc896a8f8a7418d0fa8804277e5b373df08436d73cf` |
| `O1C-0007` A355 selected order | `fdf7c3618f7c2b5d9fbb1c47a0826fb1293932016fe5602a346e9c247e188852` |
| `O1C-0007` A356 target-blind order | `0a6e32430a97c968c3a831ef23c58eaacaaf411fcc9f44e59661f62efa764159` |
| `O1C-0007` source receipts | `decffd6bd44ada221ea7ef91446983ff9823241c0274303ba84655ceb582e52f` |
| `O1C-0006` capsule manifest | `720bc88834e5ae2959ac960d4f5fe2ca1c8845283b0d32273c6ca2cfea34fdc6` |
| `O1C-0006` deterministic report | `64ace20f8798da49e6108352ea0c95459afb2a955439148cea8f357d643b870b` |
| `O1C-0006` complete order set | `964dd87ddf6cf506d9399ff6f1fb16245617bcec8f3ab66484031d79f9cd41e8` |
| `O1C-0006` source snapshot | `ef3da5d473a5a108ef3d212a1be88ac806c794a2a9c926c3fcc7330ddf8f30f3` |
| `O1C-0005` capsule manifest | `de67260cf44556a3fa48ef2b6daa1b738cf40b392739c6a05d835cbcdb1ab103` |
| `O1C-0004` capsule manifest | `ac3333606e0aaf47dc519553c0e9407fc8ab67dba5319ed340eac579cb25c7bf` |
| `O1C-0003` capsule manifest | `d7dcb2b2c3f39d866c7820dbc7423ce55b4d5c9df6634d5a00126a954a0a065d` |
| `O1C-0002` capsule manifest | `b4a242708ae30481deed5346df519bb5123c7601fa6c58b6c06bd514be314ff9` |
| `O1C-0001` capsule manifest | `376e3b27f107d132421e29c2669f468a57c8417924928ce41badadf14d3dd05f` |

## Resume here

**Current resume (supersedes historical resume text below):** O1C-0237 is the
sole live science arm. Preserve it unchanged and observe read-only to fixed
r431; r439 then completes Pair14. Do not signal, pause, restart or mutate the
controller, native process, selector, checkpoint or runtime artifacts. The
fixed r423 result and ordinary r424 continuity receipt are already consumed;
do not create another boundary before r431 unless Core/SAT/model/terminal
occurs.

Resume from the [ranked actions](research/NEXT_ACTIONS.md). O1C-0155's former
[Q062 milestone](research/O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q062_20260722.json)
remains immutable mechanism provenance, but its PID `74006` naturally ended at
489 queries with final width244, zero accepted shrinks and
`hierarchical_deletion_complete`; never restart it. O1C-0184 now provides the
[self-contained terminal package](scratch/o1c0184_o1c0155_terminal_capsule/O1C0184_O1C0155_TERMINAL_CAPSULE_20260723.json)
with frozen transcript/result hashes `ac26ec91…`/`adf08537…`; its exact commit is
the initial `e0422be` plus fresh-checkout reproducibility repair `6bb801b`.
The current exact attic is the O1C-0171-proven **85,504-key union** with
full-key fingerprint `b806410c…`. O1C-0178 additionally proves that the paid
exact-core inventory is complete at its frozen snapshot—21 unique clauses,
with zero new keys—and does not claim completeness for future artifacts.
Preserve terminal O1C-0158/O1C-0160/O1C-0161/O1C-0162 and PROVEN
O1C-0170/O1C-0171/O1C-0178 unchanged.
The highest-ROI exact rung is already-live O1C-0166 M240→M238 `{25,235}` in
native PID 42472; continue it without restart
or timeout. Its conditional endpoint is now 282,112 keys (`+196,608`) under the
current-attic overlay. O1C-0169's immutable sequence-23 candidate is
`NOT_GREEN_YET_INCONCLUSIVE` and cannot stop the PID;
O1C-0173/O1C-0174/O1C-0175/O1C-0176/O1C-0177/O1C-0179/O1C-0180/O1C-0181/
O1C-0182/O1C-0183 seal descriptive prefixes through
r31/r39/r55/r71/r95/r111/r127/r143/r159/r175, while O1C-0172 seals current
terminal accounting. O1C-0177's three cooling blocks did not
authorize a stop. O1C-0179 then raised K to `1.771296901397`, and O1C-0180
raised it again to `1.801030703063` at r119 while RP alone failed. Block
`120..127` is the first GREEN at
RP/RD/RW/K `1.517800/2.038073/0.400184/1.758803`; all 128 sealed receipts remain
status0 and no exact endpoint exists. This prospective descriptive event
strengthens the trajectory breadcrumb without authorizing a stop, switch,
causal or predictive claim. First-GREEN is consumed. O1C-0181 raises K twice,
ending at repeat-GREEN r143 / `1.885291336360`; no comparator exists beyond
r127. O1C-0182 raises K to `2.008140884458` at r151 while failing only RP;
r159 is below that maximum and NOT_GREEN, but independently fires the fixed
fallback. O1C-0183 commit `7fca50f` seals r167 NOT_GREEN solely on RP and r175
repeat GREEN/new maximum K `2.018409419024`. Sealed O1C-0185 then consumes
the fixed r191 fallback: all 192 receipts remain status0 and block `184..191`
is NOT_GREEN solely on RP at K `1.951505769979`, below the maximum, with no
terminal/SAT. Its capsule/generator/commit are
`2956509c…` / `d8163e31…` / `573ad3f0fe312432368151302fd72b977da6e22e`. O1C-0186
then raises K to `2.126809550829623` at r199 with guards `T/F/T/T`; it is
NOT_GREEN solely RP and all 200 sealed receipts remain status0. Its
capsule/generator/commit are `847904ea…` / `e0b6cb83…` /
`c4411a064b7dcfa6e8c1f806fbc8b8d4ad4c6bd8`. O1C-0187 then consumes the
absolute r223 fallback as the sole event: block216..223 passes every guard and
repeats GREEN at K `2.097090103983019`, but remains below the r199 maximum;
all 224 receipts remain status0. Its capsule/generator/commit are
`cbae452d…` / `5e88a93f…` /
`6c3ac644020d289819fbb27b5ebc2e5afc4b5aa8`. O1C-0188 then seals r247's
sole new-K event: block240..247 is all-GREEN at K `2.376537093971352`,
K-squared `343568826580407482880000/60830944122266382384983`, `+24.8625%`
versus r199. Its capsule/generator/commit are `337a5c1e…` / `1b667939…` /
`f24b89f0355fedf2787dd1af166bed26097fac5d`. O1C-0189 consumes the sole r255
fixed fallback and records all-GREEN blocks240..247/248..255 as
`POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY`; capsule/generator/commit
`97f6f0f4…` / `aee22c13…` /
`d417fee8fcc56a0c9302b7aa38a429cfa155de12`. O1C-0190 consumes the sole r287
fixed fallback; block280..287 is GREEN at K `2.2376865449562344`, below r247,
and with block272..279 forms another descriptive positive double-GREEN
breadcrumb. Its capsule/generator/commit are `a8700eaa…` / `1ebd7aa7…` /
`df3b53b01059a49c1727c21b04010ef9e4f84e6b`. O1C-0191/O1C-0192/O1C-0193
consume the sole r319/r351/r383 fixed fallbacks under
capsule/generator/commit triples `1b47f885…`/`d86a056c…`/
`837026a03b6f3935829e8a7c02dc19d8d23c2ce0`,
`c8b9fa4e…`/`6827f421…`/
`f1b1d847fad129a6404d6c0b86a978afd4bab124`, and
`4ff7a252…`/`41f2a7b9…`/
  `3d71c6de67e302aebab725d0b042003cf1cff83a`. O1C-0194/0195 seal the
  historical r407/r415 new maxima. O1C-0196 then seals the r447
  fixed-fallback/new-K co-event at K `2.463399808900144`; O1C-0198 seals r463's
  sole new maximum `2.5278320875425995`; O1C-0199 consumes r479 below that
  retained maximum. O1C-0200 freezes the natural O1C-0166 terminal: 512×status0,
  final width240, zero status10/status20/core/model/recovery and
  `UNKNOWN-AT-NATURAL-BUDGET`. Freeze that rung and never restart it. Its
  conditional 282,112-key union was not realized, and no M236 route opened.
  O1C-0197 is only endpoint-consistent on the completed identity.
  O1C-0167 `{200,18}` subsequently completed naturally under its independently
  passed GO preflight and is now frozen `UNKNOWN-AT-NATURAL-BUDGET`.
  O1C-0201 seals r0..15 as 16×status0 and strict pilot FAIL (`L15>1`,
  `U15>1`) without changing ladder authority. O1C-0202 seals r0..63;
  O1C-0203 seals r0..95 as 96×status0 with no SAT/core/model/GREEN. The final
  two blocks set successive strict K maxima `1.4976020508` and
  `1.5495842937`, with RD/RW passing while RP/K fail; all adjacent flags remain
  false. O1C-0204 seals r0..111 as 112×status0; its two tail blocks cool to K
  `1.5189337314`/`1.4797582787`, both NOT_GREEN, while r88..95 retains the
  then-current maximum. O1C-0205 seals r0..127 as 128×status0; r120..127
  rebounds to a strict new overall maximum K `1.5634132857`, still NOT_GREEN
  with RD/RW passing and RP/K failing. O1C-0206 seals r0..143 as 144×status0
  and extends the strict-max chain to `1.5870841602→1.7183272425`; the last
  block remains NOT_GREEN with RP/K failing. O1C-0207 seals r0..159 as
  160×status0; r144..151 first passes K≥1.75 and K/RD/RW, with RP alone
  failing. O1C-0208 seals r0..175 as 176×status0; r160..167/r168..175 form two
  adjacent K-gate/3-of-4 blocks and the latter sets the retained maximum
  `1.7810370431`, still RP-only fail. O1C-0209 seals r0..191 as 192×status0;
  r176..183/r184..191 cool to K `1.6908679698`/`1.5602880545`, both failing
  K/RP while passing RD/RW. O1C-0211 seals r0..199 as 200×status0 and
  consumes O1C-0167's first descriptive GREEN: r192..199 reaches
  K/RP/RD/RW `1.7622834317`/`1.5371040247`/`2.4305994138`/`1.0968129414`
  through RP rebound while K remains below the r175 maximum. O1C-0212 seals
  r0..207 as 208×status0; r200..207 returns to NOT_GREEN at
  `1.6978845547`/`1.4375931502`/`2.3546443682`/`1.0836087451`, localizing
  the first GREEN without a core/model. O1C-0214 seals r0..223 as 224×status0:
  r208..215 is NOT_GREEN at K `1.4793032144`; r216..223 is the second GREEN
  at K/RP/RD/RW
  `1.8452405296`/`1.6012867594`/`2.7814241901`/`1.1437080685` and raises
  the overall K maximum `3.6048372343%`. The two GREEN regimes are separated
  by two NOT_GREEN blocks but receipt223 has no core/model. O1C-0215 seals
  r0..239 as 240×status0. r224..231 is RP-only NOT_GREEN at K
  `1.7901377054`; r232..239 is K/RP NOT_GREEN at K `1.5704154128`; the best
  block and GREEN set remain unchanged. O1C-0216 seals r255; O1C-0217 through
  O1C-0224 then preserve the exact trajectory through the first five-GREEN
  motif at r383. O1C-0225 seals its six-GREEN right edge at r399.
  O1C-0226/O1C-0227 grow the post-edge return into four consecutive GREEN
  blocks through r431. O1C-0228 seals 448×status0 through r447: r432..439 is
  RP-only NOT_GREEN and r440..447 immediately returns GREEN at strict new
  overall K maximum `2.135275792738182`. O1C-0229 seals r448..455 as
  SGCC/RW-only NOT_GREEN and r456..463 as GREEN at the retained final maximum
  `2.1388214351741381`. O1C-0230 seals r464..471 as RP-only NOT_GREEN and
  r472..479 as GREEN. O1C-0231 then freezes the natural 512×status0 terminal:
  r480..487/r488..495/r496..503/r504..511 is RP-only NOT_GREEN/GREEN/GREEN/
  RP-only NOT_GREEN; the final canonical census is 21 GREEN / 2 structural /
  41 NOT_GREEN. Exact 512/512/512 command/receipt/ACK/checkpoint/result parity
  passes at final width240/generation0 with zero status10/status20/core/model/
  key/bit/recovery and graceful `attempt_limit_512_status0`. Controller49928
  and native50123 naturally reaped, the lock is absent and stderr is empty.
  O1C-0167 is complete and must never restart.
  O1C-0210
  separately proves a future selector-to-`solver.assume()` actuator, but
  could not retrofit PID50123 and was not used by
  O1C-0167's static-natural O1C-0211/O1C-0212/O1C-0214..O1C-0231
  boundaries. O1C-0213 v2 is separately `LIVE/OPEN` in isolated
  controller/native PID15998/16108. O1C-0232 seals the r0..191 matched natural
  control, actual r192 selector actuation, the exact r192..199 primary causal
  improvement and prospective persistence through r223. Later r224..239
  observations remain explicitly unsealed. Continue the identical resident
  process without restart or signal to fixed r255/terminal; launch no
  concurrent science. This changes no O1C-0167 interpretation.
  O1C-0168 has already
consumed its one allowed fresh control: exact r0/status0 match plus archived
r106/status20 proves the causal resident benefit only for the frozen M240
identity/equal-total-budget geometry. Never rerun it or generalize across
queries; the matched equal-budget memory-off question remains open for the
  distinct M242 identity. Do not launch O1C-0164. O1C-0153 remains parked. Do not
touch DEVELOPMENT, siblings or fresh Page 23.

The detailed historical lineage provenance continues with the authoritative
[O1C-0081 bound-differential census](research/O1C0081_BOUND_DIFFERENTIAL_CENSUS_20260720.json),
its
[human report](research/O1C0081_BOUND_DIFFERENTIAL_CENSUS_20260720.md),
the zero-solver
[O1C-0081 capsule](runs/20260720_130241_O1C-0081_bound-differential-census-v1/RUN.md),
the prior
[O1C-0080 exact-bound result](research/O1C0080_APPLE8_BOUND_CROSSING_RESULT_20260720.json),
its
[interpretation](research/O1C0080_APPLE8_BOUND_CROSSING_INTERPRETATION_20260720.md),
the sealed
[O1C-0080 capsule](runs/20260720_124516_O1C-0080_apple8-bound-crossing-v1/RUN.md),
the prior
[O1C-0079 raw decision-ownership result](research/O1C0079_APPLE8_DECISION_OWNERSHIP_RESULT_20260720.json),
the additive
[zero-call erratum](research/O1C0079_APPLE8_DECISION_OWNERSHIP_ZERO_CALL_ERRATUM_20260720.json),
the corrected
[interpretation](research/O1C0079_APPLE8_DECISION_OWNERSHIP_INTERPRETATION_20260720.md),
the sealed
[O1C-0079 capsule](runs/20260720_085738_O1C-0079_apple8-decision-ownership-v1/RUN.md),
the prior
[O1C-0078 rescue-prefix result](research/O1C0078_APPLE8_RESCUE_PREFIX_PREEMPTION_RESULT_20260720.json),
its
[interpretation](research/O1C0078_APPLE8_RESCUE_PREFIX_PREEMPTION_INTERPRETATION_20260720.md),
the sealed
[O1C-0078 capsule](runs/20260720_065505_O1C-0078_apple8-rescue-prefix-preemption-v1/RUN.md),
[the ranked actions](research/NEXT_ACTIONS.md), and the earlier
[O1C-0069 alternating-reader result](research/O1C0069_APPLE8_ALTERNATING_READER_RESULT_20260719.json),
its
[fixed-point interpretation](research/O1C0069_APPLE8_ALTERNATING_READER_INTERPRETATION_20260719.md),
the earlier
[O1C-0068 interpretation and formal threshold/minimum-UB audit](research/O1C0068_APPLE8_COMPLEMENTARY_PHASE_INTERPRETATION_20260719.md),
the exact
[O1C-0067 sealed-vault result](research/O1C0067_APPLE8_EPISODIC_VAULT_CONTINUATION_RESULT_20260719.json),
[O1C-0066 episodic-vault result](research/O1C0066_APPLE8_EPISODIC_VAULT_RESULT_20260719.json),
[O1C-0065 matched width-6 result](research/O1C0065_APPLE8_WIDTH6_GROUPED_SIEVE_RESULT_20260719.json),
[O1C-0064 resource boundary](research/O1C0064_APPLE8_CROSSBLOCK_SIEVE_4K_RESOURCE_FIX_RESULT_20260719.json)
and the positive public
[APPLE-VIEW-0009 grouped bound](research/APPLE_VIEW_0009_EXACT_GROUPED_BOUND_RESULT_20260719.json).
APPLE-VIEW-0008 remains the first certified Full-256 branch removal: six safe
trail cuts at requested 512/billed 513 conflicts, no key or truth read. O1C-0062
exposed the callback lifecycle bug; O1C-0063 repaired it; O1C-0064 then proved
that the repaired 4K path reaches the guarded `992 MiB` threshold after
`29.804627625 s`. None of those operational failures is a science result or
retriable attempt. O1C-0065 has now integrated APPLE-VIEW-0009 exactly and
completed the sole matched 512-conflict test: its bound and live cache improve,
but cuts remain `6→6` and decisions/propagations are byte-for-byte equal. Do not
repeat that comparison or jump directly to 4K. O1C-0066 now proves bounded
cross-episode archive efficacy before an operational stop: completed episodes
grow the canonical vault `0→6→12` clauses, episode 1 adds six novel clauses plus
17,257 literals and lowers minimum UB to `7.973483108047071`, with bounded peak
RSS effectively flat. Episode 2 stops at `adapter_validation` because
`joint-score-sieve-v5 soft conflict ledger differs`; it is not a scientific
negative or recovery, consumed its ordinal and must not be replayed. O1C-0067's
completed repaired-ledger continuation bills 514 conflicts,
emits only the already stored zero-based vault-index-7/eighth clause and leaves
the vault unchanged at
12 clauses. Decisions/propagations fall by `149/38,039`, but minimum UB is
`1.1375488575223374` higher and there is no novelty or recovery. O1C-0068 then
changes only the initial phase reader and, at exact `512/512/512` billing,
produces 190 novel fully emitted clauses plus five duplicates. The vault grows
`12→202` clauses and `140,483→2,399,911 B`; this large distinct exact-exclusion
population is a meaningful mechanism frontier, not recovery, UNSAT or a global
exhaustion certificate. O1C-0069 then runs the sole gated phase-1 composition
call from that state. It adds zero novelty and exactly reproduces O1C-0067's
phase-1 trajectory despite 190 additional clauses: the same 514 conflicts,
4,517 decisions, 1,192,529 propagations, bounds, emitted duplicate, terminal
assignment and trace SHA. This closes passive one-step composition, not the
vault. O1C-0070 then derives, binds and calls the `139/116/1` per-variable phase
field exactly once. Its distinct trace proves active steering, but zero emitted
clauses/key close phase-only gain. O1C-0071 then binds confidence-ranked order
once. Decisions fall by 66.78%, but the callback reasserts only the seven tail
ranks in an exact truncated binary-counter cascade, producing 91,260,183
propagations and no clause/model. O1C-0072 then consumes that immutable rank
monotonically: `255` once-returns, `255` guided releases, `900` zero fallbacks
and exactly zero redecisions. Propagations fall to `5,763,035`, a
`15.8354379246x` reduction, while `1,155` decisions still produce no clause,
model or key. This validates furnace removal and bounded release, not recovery
or entropy. O1C-0073 then returns every original rank and every released hard
opposite once. It discovers `311` novel exact exclusions in only `179` billed
conflicts, but `202+311=513` crosses the operational 512-clause archive cap by
one, so it terminates fail-closed without persisting a next vault. The paired
reader is therefore active and the capacity model is now the bottleneck. Derive
O1C-0074 as a complete causal attic plus bounded active reservoir; do not retry
O1C-0073, replay ordinal `9`, or blind-scale the cap. O1C-0074 completes that
split in four 128-conflict episodes: six rediscovered inactive clauses alter the
K256 projection, the next episode contributes 37 globally novel exact clauses,
and the complete attic reaches 550 unique clauses / 558 occurrences while live
residency remains 256. The following two episodes reproduce active SHA
`78696f2b…`, reader and sieve telemetry exactly with no emissions. Preserve the
positive cross-episode compounding and close static replay. O1C-0075 then
applies two byte-distinct K256 pages, reaches `545/545` undominated-clause
coverage with zero debt, but exactly reproduces the same trace, telemetry and
zero-emission result twice. Close pure residency rotation and preserve the
coverage ledger. The direct successor is a frozen target-free live
causal-frontier activation on union clause 526's 29 public residual literals,
not another page or K/rank/phase/horizon/RAM sweep. The exact ten-resolvent
vault remains a later compiler breadcrumb.
O1C-0076 executes that successor once and does not activate it: first parent
zero is callback 256, all 29 rows are already assigned, and 18 falsifying-sign /
11 rescue-sign skips yield zero substitutions, releases or contrasts. Close
lineage 16. O1C-0077 then stages the two ranked rescue rows before propagation:
all four original/contrast events return and trace changes, but no prune,
emission or model follows. Close lineage 17 and resume with the exact sealed
11-row O1C-0078 prefix preemptor on fresh Page 5 `07c73013…`. O1C-0078 consumes
that page and reaches parent handoff, then stops when returned-ever proposal
history meets a disappearing opposite-sign assignment. Empty stdout does not
identify the layer that created the counter-assignment; missing signed ownership
is the strongest code-path inference, not a reconstructed trace. Burn lineage
18/Page 5. O1C-0079 then passes the synthetic/runtime ownership gate and consumes
fresh Page 6 / lineage 19 once. The archived evidence proves total ownership and
qualified prefix activation; a raw substring-classifier false negative is
corrected additively with zero calls. The call still records no prune, clause,
model, key or sub-256 progress. Burn Page 6 / lineage 19. O1C-0080 then consumes
fresh Page 7 / lineage 20 exactly once at
`128/128/128`. Its same-parent reader performs `285,725` probes / `571,450`
exact child evaluations without mutating the search state. Every probe is
`NEITHER_PRUNABLE`; minimum child UB `18.464862193097684` remains
`3.8586833952047215` above tau, so there is no crossing, prune, closure, clause,
model or key. Burn Page 7 / lineage 20 and close the hard one-bit/depth-2 line.
O1C-0081 then analyzes the sealed `16,384` recorded events target-free with zero
solver calls. Removing parent medians collapses raw 95.2209% polarity to balanced
signs while preserving a 91.7528 query-priority peak versus permuted maximum
3.0907 and temporal correlation 0.8538. The frozen persistence gate is at least
37/74 parents; sparse spikes are excluded. This is a `28,672 B` O(256)
query-priority mechanism, not key-bit orientation or recovery. O1C-0082 then
passes its fixtures and consumes fresh Page 8 / lineage 21 exactly once. Its
`255` one-shot lower-UB actions all confirm, followed by `257` safe trail cuts
whose exact no-goods are all globally novel. Minimum visited UB becomes
`13.019691682287633`, the native call stops at the first active-vault capacity
overflow after only nine conflicts, and the final priority bank is retained.
This is real exact-exclusion science gain without a key, model, entropy estimate
or matched no-action counterfactual. O1C-0083 ingests that harvest and seals
Page 9; O1C-0084 burns Page 9 at the Darwin loader without native science.
O1C-0085 repairs launch transport and consumes fresh Page 10 / lineage 23 once
at exact `128/128/128`. Its base sieve fully emits 23 additional globally novel
trail-UB clauses / 67,130 literals, while the distinct failure-first action-
crossing counter stays zero. The next vault remains available and the bank
evolves to `2c0c4ccb…`. O1C-0086 rolls those clauses into fresh Page 11 and emits
202 more globally novel clauses / 546,864 literals at `128/131/131`; next vault
remains available and bank evolves to `658fd285…`. No key/model/closure/entropy-
domain gain follows. Burn Pages 8–11 and resume only through zero-call ingestion
of all 202 clauses plus fresh bounded Page 12 under H091.
Do not enlarge the decoy panel or repeat O1C-0058's attended-base positive-delta
rule.

O1C-0055/0056 remain closed: exact clause membership and unique owner
localization do not rescue fixed negative conflict credit. A later causal
successor may condition the retained exact role on outcome or utility, but has
no efficacy claim yet.

APPLE-VIEW-0001..0004 are closed at their measured algebraic/local boundaries.
APPLE-VIEW-0005/0006 establish exact sparse certificates and held-out transfer
of their membership, but not better first-conflict scheduling. APPLE-VIEW-0007
closes its single static proof-edge successor at raw
`1,340 > 1,268 > 1,031`; certificate `1,003` cannot pass and loses unary `997`.
Do not refit unary or rescue the edge reader. Static/global relation and
negative action cycling, positive trail survival and fixed negative clause-role
credit are insufficient. Do not revisit owner localization.

The A325/A526 bit codec, search backends and public verifier remain ready for an
exact complement or bounded exact-containing beam. The relational branch need
not wait for that fixed-mask gate: score joint rank, effective residual width and
time-to-hit directly, while keeping the eight-bit oracle zone labelled as a
ceiling rather than recovered attacker information.

All writes remain in this lab. Every sibling repository remains read-only.
