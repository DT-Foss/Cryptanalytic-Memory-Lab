# O1C-0119 — Full256 exact assumption-core export

Created: 2026-07-22 01:27:24 CEST

Source commit: `f7a6f0cdda043785d129fa69fc30160ea65a84bf`

Classification: `EXACT_STRUCTURED_KEY_DOMAIN_CORE_EXPORT`

## Command

```text
PYTHONPATH=src:scratch python3 scratch/full256_k44_assumption_core_screen.py --output research/SCRATCH_FULL256_K44_ASSUMPTION_CORE_RESULT_20260722.json
```

## Exact result

- Both persistent Full256 arms exported failed-assumption cores for all `48/48`
  public wrong-key candidates at the frozen 4,096-conflict horizon.
- C8 and A518B-K4,4 produced the same 48 globally distinct direct clauses, all
  width 255. Each excludes an exact two-key subcube.
- Same-arm one-hop resolution produced 32 arm-qualified width-254 clauses and
  16 globally distinct clauses. Each excludes an exact four-key subcube.
- The 16 distinct resolvents are exactly the intended top-1/one-bit contrast
  star. All direct cores omit variable 256; every resolvent omits variable 256
  and its contrast pivot.
- The combined exact set contains 64 globally distinct clauses and a 47-clause
  signed-subsumption antichain. The revealed historical target satisfies all
  64 clauses and is SAT in both formulas.
- No exact key or unit key bit was recovered in this call.

## Resources and seals

- Wall: `8.57129045802867 s`; child CPU: `7.628467 s`.
- Process peak RSS: `95,731,712 B`; no GPU/MPS, Page, fresh-target or sibling
  work.
- Runner SHA-256:
  `012e21ab6ffa8907f3501054e36abce16fc117239595958b9e4d1fb450608942`.
- Native adapter SHA-256:
  `60180481eb1c6a12d1bfd048d6b4907783e532fc4a291c0cbf3b844d0e2479ba`.
- Attacker-freeze SHA-256:
  `19212c6dead839e202ea9a0134d9b4be17121f3d9e9ce7eb34c3adc1c8b0a77b`.
- Immutable result SHA-256:
  `98242739dc5e817087f08363154809a228bf7f87fc0ad1cb4e5ee6296d76a902`.

## Claim boundary and successor

This is the first exact key-only consequence population exported from the real
public eight-block Full256 relation in this lab. Its width pattern is dominated
by assumption-order/contrast geometry and is not a recovered posterior. The
immediate successor recursively feeds each exact failed core back as a smaller
partial assumption set, measuring how far one persistent proof state can
distill the excluded subcube before reaching its terminal frontier.

Artifact: [`research/SCRATCH_FULL256_K44_ASSUMPTION_CORE_RESULT_20260722.json`](../../research/SCRATCH_FULL256_K44_ASSUMPTION_CORE_RESULT_20260722.json)
