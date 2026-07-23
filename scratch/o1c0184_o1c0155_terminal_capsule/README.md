# O1C-0184 — O1C-0155 terminal capsule

This package preserves the terminal O1C-0155 evidence without adding the
user-owned live research artifacts to version control. The one-time writer
copies their exact bytes into immutable package-local files and writes a
deterministic manifest. Normal verification reads only those frozen copies.

## Claim boundary

The living mechanism was already `PROVEN`. This capsule establishes only the
terminal local no-gain endpoint recorded by O1C-0155:

- q0 is the accepted-false status-20 M244 core feed;
- q1 through q488 are status 0;
- the footer reports 489 queries, zero SAT, one UNSAT, 488 UNKNOWN, zero
  accepted shrinks, and final width 244;
- the result's `last_query` is exactly transcript q488;
- O1C-0168's use of a freed core is separate prior evidence and is not replayed.

It makes no new core, key, recovery, or causal claim. It performs no solver or
scientific call, reads no reveal/target, and starts, stops, or signals no
process.

## Frozen inputs

| Frozen file | Bytes | SHA-256 | Mode |
| --- | ---: | --- | --- |
| `frozen/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl` | 445999 | `ac26ec91f9eefc51368ea2d69591186240568345521d3459cd28fc794946df0f` | `0444` |
| `frozen/O1C0155_RESIDENT_PROOF_LOOP_RESULT_20260722.json` | 1566 | `adf08537958df0004596d5188a87f95a5c0875e395537c07a1bab7aafcb9a568` | `0444` |

The committed Q062 milestone is pinned as
`5294d896319560ab5e50cb0e319a453b1a031964b3b6d731434717e3c4935111`.
Its 58,066-byte transcript prefix is independently checked as
`c1325190312a9244116117bf80c7386cbae061fed9d37036dcc8b645821f0223`.

## Commands

Run the one-time seal while the two live research inputs are present:

```sh
make write
```

Every target is created with atomic no-replace semantics and exact mode
`0444`. A second write fails without changing any output.

Git records regular files as mode `0644`, not `0444`. Therefore each
verification target first validates the three pinned sizes and SHA-256 values,
rejects symlinks and unexpected modes, and only then restores mode `0444`.
This makes the same package reproducible from a fresh Git archive without
weakening the byte identity or no-replace contract.

After sealing or a fresh checkout, verification is self-contained:

```sh
make all
```

`make all` runs formatting, lint, type checks, fresh-checkout mode
materialization, mutation/truncation/symlink/no-replace tests, immutable
verification, and a byte-for-byte manifest regeneration diff.
