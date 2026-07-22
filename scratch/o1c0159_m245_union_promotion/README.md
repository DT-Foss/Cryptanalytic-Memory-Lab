# O1C-0159: paid M245 exact-union promotion

O1C-0159 performs zero new scientific or full-round calls. It promotes five
already-paid, same-formula `status=20` M245 rows into the exact Attic:

- O1C-0131 P034/P110/P159/P244, each at q126;
- O1C-0136 at q124;
- O1C-0136 q125 is verified as the zero-conflict exact refeed of q124 and is
  retained as provenance, never counted as a sixth clause.

The generator cryptographically verifies each raw header and paid row, binds
the rows to the two sealed manifests and byte-identical full-round CNFs, and
reconstructs the sealed O1C-0146 5,120-key Attic from its nine exact clauses.
It then enumerates all 65,536 full 256-bit keys in the 16-coordinate union and
checks actual clause membership. No analytic overlap shortcut supplies a
count.

Reproduced result:

- five unique M245 clauses, 2,048 complete keys each;
- all ten promoted-clause pairwise intersections are zero;
- promoted union: 10,240 keys;
- overlap with the existing Attic: 2,560 keys;
- exact marginal gain: 7,680 keys;
- combined exact Attic: 12,800 keys.

This is exact complete-key domain pruning, not recovered bits or a recovered
key. The capsule classification is `PROVEN`; any mismatch in the expected
enumeration is surfaced as `IMPLEMENTATION-DEFECT` and no capsule is written.

Commands:

```sh
make test
make verify
```

`make write` is intentionally one-shot and refuses to overwrite the immutable
read-only JSON capsule.
