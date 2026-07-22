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
| M238 `{251,252}` ladder rung | `UNKNOWN-AT-BUDGET` | O1C-0162 ends naturally after 128 causally ACKed status-0 windows in native PID 33637: 524,380 conflicts, 1,298,853 decisions, 52,715,006,092 propagations and 23,981.684727 s native query wall at 453,443,584 B peak. The same-query resident regime shift is strong: all 50 receipts 78..127 stay below 9,100 decisions; the last eight average 7,192.75 decisions and 432,040,693.625 propagations versus 16,037.75 and 309,502,539.125 initially (`-55.151128%`, `+39.591971%`, and `+211.249679%` propagations per decision). Receipt 98 reaches 4,382 decisions. This terminal means only that this coordinate pair was not proved in this state and budget; it changes no prior exact rung and claims no new exact gain |
| Alternative M238 `{25,235}` ladder rung | `OPEN` | O1C-0166 is the first fresh disjoint frozen-order pair after exhausted `{251,252}`. It starts from proven M240 in fresh native PID 42472, retains no O1C-0162 in-memory state, and may compound up to 512 identical windows without timeout. Its first receipt is status 0 at 19,270 decisions / 177,221,718 propagations and is causally ACKed before the process continues. The conditional exact endpoint is again a 262,144-key cube, 65,536-key overlap, `+196,608` marginal keys and a 264,704-key union |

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
PROVEN O1C-0160, terminal O1C-0161 and terminal O1C-0162 unchanged. O1C-0166 is
already compounding the alternative M238 `{25,235}` query in native PID 42472;
continue that process without relaunch, restart or timeout. O1C-0164 remains
ineligible. O1C-0165 remains reserved for an exact positive M238 parent. A
matched memory-off/control is still required before any causal speedup claim.
