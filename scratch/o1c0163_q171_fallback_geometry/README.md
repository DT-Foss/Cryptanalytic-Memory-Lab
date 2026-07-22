# O1C-0163 Q171 fallback geometry

O1C-0163 preserves one exact, deterministic fallback breadcrumb from the live
O1C-0155 stream without consuming another scientific call. Q171 attempted to
drop variables `{158,187}` from the active M244 mask. Its paid receipt returned
status 0, so Q171 remains `UNKNOWN-AT-BUDGET`: it is not an exact failed-core
proof and this directory does not promote it into the Attic.

What is exact here is the conditional geometry. The generator reconstructs all
15 proven clauses in the sealed O1C-0160 Attic through the pinned O1C-0159 and
O1C-0160 provenance, then enumerates every one of the `2^14` complete keys in
the Q171 cube:

- Q171 cube coverage: 16,384 keys;
- overlap with the proven 18,944-key Attic: 4,096 keys;
- conditional marginal: 12,288 keys;
- conditional resulting union: 31,232 keys.

The 4,096-key overlap is independently witnessed by two equal projections in
the Q171 cube: the proven `P034_P110_P244_M244` clause and the proven
`O1C0158_M242` clause. This is useful geometry, not evidence that the remaining
12,288 keys are currently excluded.

## Immutable live boundary

The mutable O1C-0155 transcript is read only through byte `157103` (exclusive),
which ends exactly at line 173, the Q171 receipt. The pinned prefix SHA-256 is
`4d5f9c2bafb37c15b3d7b4f938a0faf8d86c60c9692a09aa1f55796783fd5849`.
The raw Q171 line begins at byte `156194`, is 909 bytes, and has SHA-256
`b0f5e5d56f3232269129763ab268feabc0b15572e59102422e5f21ff42f46ed8`.
No suffix byte is read, so later live receipts cannot alter this capsule.

## Reproduce

```sh
make check
make test
make capsule
```

The generator uses only Python's standard library. It does not invoke a solver,
ChaCha, a native binary, or any live-process control. The capsule classification
is `EXACT_CONDITIONAL_GEOMETRY_FALLBACK_BREADCRUMB`; promotion explicitly
requires a future exact status-20 proof.
