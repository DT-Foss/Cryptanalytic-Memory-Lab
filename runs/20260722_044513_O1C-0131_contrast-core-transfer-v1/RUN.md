# O1C-0131 — Exact contrast-core transfer

- **Result time:** 2026-07-22T04:45:13+02:00
- **Classification:** `EXACT_CONTRAST_CORE_TRANSFER`
- **Formula:** Full256 eight-block A518B-K4,4, SHA-256 `7ee69899…`
- **Reveal/Page:** neither read nor consumed

Four one-bit contrast centers at key coordinates 34, 110, 159 and 244 were
streamed through independent persistent CaDiCaL 3.0.0 states. Every arm began
with an exact width-255 failed-assumption core. At query 31, every arm accepted
the same size-eight deletion and returned the same exact width-247 mask:

`00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f`

Thus variables 1..8 and 256 are free at four distinct centers. Each accepted
core was immediately re-fed and returned status 20 again. The four winning
native-row hashes are `8f1e00c6…`, `eff7b870…`, `86e9b747…` and `2493025f…`.

Resolving each contrast clause with the sealed O1C-0120 center clause on its
single complementary pivot produces four exact width-246 clauses. Each frees
the first byte, bit 256 and one of the four pivot coordinates. Exhaustive
enumeration over the 14-coordinate union proves that the old center plus the
four new subcubes exclude exactly 3,072 distinct complete keys. This is 3× the
single O1C-0120 subcube and 768× O1C-0119's four-key predecessor.

No bit or key was recovered. The result establishes repeated local exact-core
geometry across contrast centers and motivates a double-flip square: a matching
fourth corner permits sound multi-step resolution to a width-245 clause with
two pivot coordinates free.

Authoritative result: [O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json](../../research/O1C0131_CONTRAST_CORE_TRANSFER_RESULT_20260722.json)
