# O1C-0116 — HAMIR-16 identity-residual interpretation

Completed 2026-07-21 15:26:14 CEST from source freeze `6c3015c`.

## Question

Does preserving the active minimum-clause witness, its canonical identity and
its exact coordinate-intervention response rescue portable key-bit orientation
after O1C-0114's unconditional local aggregation failed?

## Result

No. Under four-target BUILD leave-one-out, the frozen O1C-0114 backbone has mean
NLL `0.685181237766`. Adding the primary HAMIR residual yields
`0.685724483874`, a loss of `0.000543246107` nat/active-bit. Active correctness
is unchanged at `294/491`; three of four outer folds select the exact identity
branch (`alpha=0`), and the sole nonzero fold also worsens NLL.

| Arm | Active | Mean NLL | Improvement over O1C-0114 | Selected alphas |
|---|---:|---:|---:|---|
| O1C-0114 identity | `294/491` | `0.685181238` | — | — |
| Primary HAMIR | `294/491` | `0.685724484` | `-0.000543246` | `0,0,0.86,0` |
| Identity-erased | `289/491` | `0.686304250` | `-0.001123012` | `1.665,0,1.11,0` |
| Target-salted | `290/491` | `0.685806331` | `-0.000625093` | `1.015,0,1.75,0.515` |
| Key-rotated | `291/491` | `0.685695824` | `-0.000514586` | `0,0,0.345,0.88` |

All scientific gates fail. Each matched control wins on only one of four folds;
key rotation is marginally better than primary by `0.000028660` NLL. Exact
branch-swap antisymmetry is verified with maximum fitted-readout negation error
`0.0`, so the null is not caused by a broken polarity contract.

## Boundary

This refutes retained, Counter-aggregated H16 active-witness HAMIR as an
additive bit-orientation residual. It does **not** refute raw proof chronology,
other causal observables, other horizons, or ChaCha20 inversion in general.
There is no attacker-valid recovery: recovered bits `0`, fresh targets `0`,
DEVELOPMENT label reads `0`, solver calls `0`, and Page 23 remains unburned.

The bounded carrier is `16,673` B; HAMIR plus readout is `16,801` B and the
composed O1C-0114+HAMIR deployment state is `16,937` B, independent of stream
length. The formal run performs `36,864` candidate forward evaluations in
`16.481279` s wall at `133,758,976` B peak RSS.

## Decision

Do not sweep HAMIR widths, phases, ridge grids or witness variants over the same
retained H16 fields. Preserve O1C-0114 unchanged. O1C-0117 moves the tap before
the first Counter collapse, regenerates chronological native RUP event streams
on the four public BUILD targets, and compares a bounded recurrent chronology
reader with count-preserving order destruction and coordinate rotation.

Authoritative artifacts: [result](O1C0116_HAMIR_RESPONSE_RESULT_20260721.json),
[design](O1C0116_HAMIR_RESPONSE_DESIGN_20260721.md), and
[capsule](../runs/20260721_132558_148790_O1C-0116_hamir-response-v1/RUN.md).
Result SHA-256: `9c9715f52a045fa61e1dcd61bad9b02ab5195b03bdf08d0a6628e0d520bcf05c`.
