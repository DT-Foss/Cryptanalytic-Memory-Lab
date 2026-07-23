# O1C-0178: paid exact-core inventory closure

O1C-0178 seals a zero-science inventory result:
`VERIFIED_PAID_EXACT_CORE_INVENTORY_CLOSED_AT_SNAPSHOT`.

The exhaustive project-only discovery pass includes hidden and ignored
`*.json`/`*.jsonl` paths. At the frozen boundary it contains 2,299 paths and
52 raw-schema `status=20`, width-at-most-245 occurrences: 41 authoritative
scientific rows, three byte copies, and eight toy rows. Canonical literal-SHA
deduplication leaves exactly 21 real same-CNF paid exact cores:

- M245: 9;
- M244: 10;
- M242: 1 (`5a756681...`, already O1C-0160);
- M240: 1 (`609fe7a5...`, already in the current chain).

The ten M244 identities are the `e2470369...` baseline, both O1C-0170 natural
promotions, six O1C-0171 promotions, and the fully subsumed `c2bcdcf...`
control. The scan/current-chain set difference is empty. Derived resolution
clauses are not raw paid rows; toy 256-variable objects and byte copies are
classified separately. `status=0` is rejected before width or mask handling.

All representatives are formula-gated to CNF SHA-256
`7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd`.
Twenty-one snapshot source/file/prefix/row hashes and 21 launch/formula
identities are pinned. Mutable sources are replayed only through byte-exact
paid prefixes, so suffix appends cannot alter the sealed snapshot.

The current exact Attic is independently reconstructed at 85,504 complete
keys with fingerprint
`b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b`.
The closure adds no clauses or keys and performs no solver, Full-Round,
reveal, page, recovery, or process operation.

The owned result and the concurrently created post-boundary O1C-0177 capsule
are the only explicit path exclusions. A pre-existing zero-byte `.json` is
recorded as a non-candidate artifact; pinned candidates remain strict JSON.

Commands:

```sh
make check
make test
make scan
make write
make verify
make diff
```

`make write` is one-shot: it atomically publishes an exact-mode `0444` result
and refuses replacement.
