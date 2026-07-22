# Invariant Science Ledger

This ledger is the authoritative interpretation boundary for the active
resident exact-search line. Compaction, a later UNKNOWN receipt, or a negative
subtest must not silently change another entry.

| Item | State | Exact boundary |
|---|---|---|
| O1 Living Exact Search resident closed-loop mechanism | `PROVEN` | O1C-0155 executes many Full-Round queries in one native PID, retains solver state, causally ingests every receipt, advances selector generations/orders before later commands, and continues after status 0 |
| Cold `{9,10}` coordinate transfer | `UNKNOWN-AT-BUDGET` | O1C-0157 returned status 0 for fresh M244-injected M242 at 4,096 conflicts; this means only “not proved in this cold state and budget” |
| Warm-state compounding of the identical `{9,10}` query | `PROVEN` | O1C-0158 keeps the identical M242 query in one PID: attempt 0 and 15 immediate retries return status 0, then attempt 16 returns status 20 after 67,132 cumulative conflicts; all receipts and ACKs are causally retained |
| M242 / narrower exact core / new domain gain | `PROVEN` | O1C-0158 returns and adopts the full exact M242 core; O1C-0160 exhaustively promotes it from the 12,800-key attic to 18,944 complete excluded keys (`+6,144`) |
| Causal performance benefit over memory-off | `OPEN` | Requires a matched memory-on/memory-off comparison; the existence of the living mechanism itself does not depend on this comparison |
| M240 `{225,246}` next ladder rung | `PROVEN` | O1C-0161 keeps the identical M240 query in native PID 82070: attempts 0..105 return status 0 and attempt 106 returns status 20. Across 107 attempts it records 438,214 conflicts, 791,022 decisions, 53,855,841,732 propagations and 20,891.325370 s native query wall at 378,290,176 B peak; exhaustive projection promotes the exact attic 18,944→68,096 complete keys (`+49,152`). This is exact exclusion, not key recovery or an equal-budget memory-off speed claim |
| M238 `{251,252}` next ladder rung | `OPEN` | O1C-0162 remains live in native PID 33637. Receipts 0..95 are 96 causally ACKed status-0 windows of the identical query in the same solver instance: 393,286 cumulative conflicts, 1,090,304 decisions and 39,460,614,884 propagations. The last eight windows average 7,525.625 decisions and 449,826,120.375 propagations versus 16,037.75 and 309,502,539.125 for the first eight (`-53.075556%` decisions, `+45.338427%` propagations and `+209.728607%` propagations per decision). All 18 receipts 78..95 stay below 9,100 decisions; the five lowest-decision receipts all occur in that regime, led by receipt 80 at 6,168 decisions. Receipt 58 retains the 528,145,539-propagation maximum. This is a same-query resident regime shift, while the exact M238 terminal and any matched memory-off speed attribution remain open. Its conditional exact endpoint remains a 262,144-key M238 cube, 65,536-key overlap with the 68,096-key attic, `+196,608` marginal keys and a 264,704-key union |

## Interpretation rules

- `UNKNOWN` is local to the exact state, query and budget. It does not refute
  the resident architecture or invalidate prior exact artifacts.
- Warm-state compounding is now independently proven by O1C-0158; it does not
  become a memory-off performance claim without the matched comparison.
- Use only `PROVEN`, `OPEN`, `UNKNOWN-AT-BUDGET`, `FALSIFIED`, or
  `IMPLEMENTATION-DEFECT` for this line.
- State a result at its narrowest boundary, then execute the highest-ROI next
  discriminator. Do not reopen established entries without a concrete
  contradictory artifact.

## Active resume

Continue O1C-0155 in PID 74006 without restart. Preserve terminal O1C-0158,
PROVEN O1C-0160 and terminal O1C-0161 unchanged. O1C-0162 is already compounding
the identical M238 `{251,252}` query in native PID 33637; continue that process
without relaunch, restart or timeout. O1C-0164's Q171 fallback predicate was a nonpositive
M240 terminal; status 20 makes that branch ineligible, and it remains unused.
A fail-closed O1C-0165 M236 `{25,235}` continuation is implementation-ready at
commit `1227b3d`, but cannot seal or launch before an exact positive M238 parent.
A matched memory-off/control is still required before any causal speedup claim.
