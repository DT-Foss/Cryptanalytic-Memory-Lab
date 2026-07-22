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
| M240 `{225,246}` next ladder rung | `OPEN` | O1C-0161 must return status 20 for the sealed M240 query or a publicly verified SAT model; its conditional exact endpoint is 18,944→68,096 keys (`+49,152`) |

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

Continue O1C-0155 in PID 74006 without restart. Preserve terminal O1C-0158 and
PROVEN O1C-0160 unchanged. Next, use O1C-0156's explicit receipt-linked
same-mask retry in O1C-0161: inject exact M242, query M240 `{225,246}` in one
PID with no wall timeout, and promote only status 20 or a publicly verified SAT
model. A matched memory-off/control is still required before any causal speedup
claim.
