# O1C-0170: natural M244 exact-union promotion

O1C-0170 performs **zero new solver or Full-Round calls**. It promotes two
exact M244 clauses that completed naturally in the long-running O1C-0126 and
O1C-0131 arms into the sealed 68,096-key O1C-0159 → O1C-0160 → O1C-0161
Attic.

The generator fail-closes on the SHA identity and semantic contents of:

- O1C-0160's immutable exact-union capsule and pinned reconstruction code;
- O1C-0161's preflight, full 109-line LIVE transcript and terminal result,
  including 106 status-0 receipts followed by its exact status-20 M240 core;
- O1C-0126 BYTE_FORWARD's manifest, result, complete 497-line LIVE transcript
  and immutable ensemble completion record;
- O1C-0131 P159's manifest, result and complete 498-line LIVE transcript. Its
  terminal arm result plus native footer is the arm-completion record; the
  other O1C-0131 arms need not be complete and no mutable ensemble checkpoint
  is trusted.

For both natural arms it validates every query ordinal and cumulative counter,
all status-20 and accepted-shrink transitions, the accepted width trajectory,
the native footer, `page_burns=0`, `historical_reveal_read=false`, no wall-clock
timeout, the shared Full-Round CNF hash, and the terminal clause constructed
from candidate plus mask.

It then enumerates all **524,288 complete 256-bit keys** in the common
19-coordinate domain and evaluates every one against all 16 baseline clauses
and both M244 promotions. Counts and both ordinal/full-key membership
fingerprints are hard-gated.

Reproduced result:

- sealed baseline: 68,096 complete keys;
- BYTE_FORWARD: coverage 4,096, overlap 2,560, marginal **+1,536**;
- P159: coverage 4,096, overlap 2,048, marginal **+2,048**;
- pairwise promotion intersection: **0**;
- combined marginal: **+3,584**;
- new exact union: **71,680 complete keys**.

`exact_clause_inventory` exports every baseline and promotion clause as a
self-contained `candidate_hex` + `mask_hex` + `clause_sha256` row so the next
exact promotion can reconstruct the full Attic rather than trust counts.

This is exact domain pruning, not recovered bits or a recovered key.

```sh
make test
make verify
```

`make write` is deliberately one-shot. The capsule is atomically published
without replacement and has mode `0444`.
