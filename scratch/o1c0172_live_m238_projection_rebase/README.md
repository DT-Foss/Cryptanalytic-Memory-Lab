# O1C-0172: live M238 projection rebase

O1C-0172 is a fail-closed, zero-science accounting capsule for the already
launched O1C-0166 `{25,235}` M238 target. It does not run a solver, consume a
page, read a reveal, inspect a live transcript, or start, stop, or signal any
process.

The capsule pins the proven O1C-0171 Attic at:

- capsule SHA-256
  `60baa5ef6769ba6e6ac07da0dca191cb5a677d6b68e7e34c0135807769cc078f`;
- generator SHA-256
  `621ea61f9b200d82aa439df23a4548dbe333906b169cc1f01c428313ee9b5c03`;
- source commit `2628e53be92a6b5b368f424cb80388b39a6d3372`.

It also pins the immutable O1C-0166 preflight at
`5e978393ece0017007f0275287530b605972b768cdb5a08a96c4cc29a8a32018`
and verifies the original candidate, mask, clause digest, parent, dropped
variables `{25,235}`, formula, and seed. The scientific target is unchanged.

## Exact reconstruction

The standard-library generator reconstructs all 18 clauses in the sealed
O1C-0170 inventory plus all six exact promotions sealed by O1C-0171. It then
enumerates each clause's complete 256-bit falsifying subcube and forms the
literal global set. Independently, it enumerates the entire unchanged M238
target subcube and performs literal set intersection, difference, and union.

Hard-gated results:

- current proven Attic: 24 clauses, 85,504 complete keys,
  `b806410c6392d19f2c092b8e7a3bbdbe3cbabdce3140dd124631f82e1036b25b`;
- unchanged target coverage: 262,144 complete keys,
  `5ef275dc456bdf8fe8069c5af64dc28771a2504d283de067a64fa8733144e620`;
- overlap: 65,536,
  `4984a1440268823653ad2f51baca206dfaca542a2b917bb3c4930754ac2e3e23`;
- conditional marginal: 196,608,
  `6fbd663dafbebc006976f1f01d59b1c444cf8c1528e8b890f16b70227e2c7152`;
- conditional projected union: 282,112,
  `25ecda69e1bf559935e53ec53a33f96847906630149a6f261b63421d8de6fda1`.

The last two quantities become scientific exact-union gains only if O1C-0166
terminates with an exact `status=20` clause. O1C-0172 makes no new exact-clause,
key, bit, or recovery claim.

## Supersession boundary

The old O1C-0166 preflight values 68,096 current keys and 264,704 projected
union keys remain immutable launch-time provenance. O1C-0172 neither rewrites
nor invalidates them. It supersedes only the post-terminal exact-union
accounting that would be applied to the unchanged target, because O1C-0171
enlarged the proven Attic after launch.

Commands:

```sh
make test
make lint
make write
make verify
```

`make write` is one-shot. The timestamped capsule is created atomically with
mode `0444` and is never replaced.
