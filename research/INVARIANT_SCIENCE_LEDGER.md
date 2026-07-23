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
| Causal performance benefit over memory-off | `OPEN` | O1C-0168 now prepares the exact one-call control at commit `7ddd623`: a fresh process must canonically reproduce O1C-0161 r0 under the same binary/formula/clause/query/order/seed while the archived one-PID trajectory reaches status20 at r106. Native capacity 512 and executor query cap 1 are separately sealed; the full 107-receipt resident comparator is audited. The scientific control call has not run, so the ledger state remains OPEN |
| M240 `{225,246}` next ladder rung | `PROVEN` | O1C-0161 keeps the identical M240 query in native PID 82070: attempts 0..105 return status 0 and attempt 106 returns status 20. Across 107 attempts it records 438,214 conflicts, 791,022 decisions, 53,855,841,732 propagations and 20,891.325370 s native query wall at 378,290,176 B peak; exhaustive projection promotes the exact attic 18,944→68,096 complete keys (`+49,152`). This is exact exclusion, not key recovery or an equal-budget memory-off speed claim |
| Complete paid-M244 attic inventory | `PROVEN` | O1C-0170 promotes two naturally terminal exact M244 clauses for 68,096→71,680 (`+3,584`); O1C-0171 promotes six additional already-paid status-20 M244 receipts for 71,680→85,504 (`+13,824`). The cycle adds 17,408 exact complete-key exclusions with zero new solver calls. Final full-key fingerprint is `b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b`; the O1C-0136 adaptive M244 control is fully subsumed and contributes zero |
| Current O1C-0166 M238 union accounting | `PROVEN` | O1C-0172 reads only immutable O1C-0171/O1C-0166 inputs and independently reconstructs 24 clauses / 85,504 keys. The unchanged `{25,235}` target covers 262,144 keys, overlaps 65,536, contributes a conditional `+196,608`, and would produce 282,112 keys with fingerprint `25ecda69…`. This is zero-call conditional accounting, not an O1C-0166 exact endpoint; the launch-time 68,096/264,704 artifact remains immutable provenance |
| M238 `{251,252}` ladder rung | `UNKNOWN-AT-BUDGET` | O1C-0162 ends naturally after 128 causally ACKed status-0 windows in native PID 33637: 524,380 conflicts, 1,298,853 decisions, 52,715,006,092 propagations and 23,981.684727 s native query wall at 453,443,584 B peak. The same-query resident regime shift is strong: all 50 receipts 78..127 stay below 9,100 decisions; the last eight average 7,192.75 decisions and 432,040,693.625 propagations versus 16,037.75 and 309,502,539.125 initially (`-55.151128%`, `+39.591971%`, and `+211.249679%` propagations per decision). Receipt 98 reaches 4,382 decisions. This terminal means only that this coordinate pair was not proved in this state and budget; it changes no prior exact rung and claims no new exact gain |
| Alternative M238 `{25,235}` ladder rung | `OPEN` | O1C-0166 is the first fresh disjoint frozen-order pair after exhausted `{251,252}`. It starts from proven M240 in native PID 42472, retains no O1C-0162 in-memory state, and may compound up to 512 identical windows without timeout. Receipts 0..71 are immutably sealed status0 through O1C-0176 (prefix SHA `069d2938…`, capsule `87e82b7a…`, commit `bc9dd2d`). Block56..63 first closes RD at `2.140010` and reaches K `1.749907`, only `0.0000925543` below gate; block64..71 strengthens RD to `2.303230` but RP falls to `1.289456`, causing the first K decline to `1.723343`. This localizes implication pressure as the present component bottleneck but remains descriptive and authorizes no stop/switch. Further sealing is event-driven at natural endpoint, GREEN, new K maximum above `1.7499074456632`, or fallback r95. Against the current 85,504-key attic, the conditional exact endpoint remains a 262,144-key cube, 65,536-key overlap, `+196,608` marginal keys and a 282,112-key union |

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
PROVEN O1C-0160, terminal O1C-0161, terminal O1C-0162 and PROVEN
O1C-0170/O1C-0171 unchanged. The current exact attic is 85,504 complete keys.
O1C-0166 is
already compounding the alternative M238 `{25,235}` query in native PID 42472;
continue that process without relaunch, restart or timeout. O1C-0176 seals
status0 receipts through r71 and localizes the current score failure to RP after
RD first closes. Observe only natural endpoint, GREEN, a new K maximum above
`1.7499074456632`, or the fixed r95 fallback; do not reinterpret non-green
blocks as a terminal. O1C-0164 remains
ineligible. O1C-0165 remains reserved for an exact positive M238 parent.
O1C-0167 at commit `995e354` is the fail-closed `{200,18}` successor only after
a natural 512-status0 O1C-0166 terminal. O1C-0168 at commit `7ddd623` is the
prepared one-call matched control and must wait for naturally free compute. A
matched memory-off result is still required before any causal speedup claim.
