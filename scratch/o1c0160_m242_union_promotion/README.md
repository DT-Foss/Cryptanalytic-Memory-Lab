# O1C-0160: paid M242 exact-union promotion

O1C-0160 performs zero new solver or Full-Round calls. It promotes the exact
M242 clause already paid for by O1C-0158 into the O1C-0159 exact Attic.

The generator pins and verifies:

- O1C-0159's immutable `PROVEN` capsule (`f2ebb17b...`) and its paid-provenance
  reconstruction code;
- O1C-0158's final result (`611b19f...`), preflight, and full live transcript
  (`dd33d4b...`), including the raw terminal status-20 row;
- one native PID, sixteen prior status-0 attempts, the seventeenth status-20
  receipt, 67,132 cumulative conflicts, and the exact M242 clause hash
  `5a756681...`;
- the same immutable Full-Round eight-block CNF identity on both sources.

It reconstructs all fourteen clauses in the current 12,800-key Attic and then
enumerates all 65,536 complete 256-bit keys in their common 16-coordinate
domain. Membership is evaluated against every exact clause; counts are not
copied from either predecessor.

Reproduced result:

- current exact Attic: 12,800 complete keys;
- O1C-0158 M242 clause: 16,384 complete keys;
- exact intersection: 10,240 keys;
- exact marginal gain: 6,144 keys;
- combined exact Attic: 18,944 keys.

The capsule also seals ordinal and full-key membership fingerprints for every
set and per-clause accounting for all fourteen O1C-0159 sources. This is exact
complete-key domain pruning, not recovered bits or a recovered key.

Commands:

```sh
make test
make verify
```

`make write` is deliberately one-shot and refuses to overwrite the immutable,
read-only JSON capsule.
