# O1C-0196 r447 fallback and strict-K coevent

This directory seals the audited O1C-0166 receipt-447 event. The predefined
fixed fallback and the first strict K maximum since r415 occur at the same
horizon. They are coevents; neither is represented as the sole sealing trigger.
There is no terminal/SAT, core, recovery, public-model, stop, switch, signal, or
other process action.

## Audited boundaries

- LIVE header plus receipts `r0..r447`: 703,109 bytes, 449 lines,
  SHA-256 `26976f6a0a97c137aac397bcd0997b3d9aa2efee50f7c81cb9d67b437352a8b9`.
- ACK records `r0..r447`: 287,396 bytes, 448 lines,
  SHA-256 `812eff3a01734c27afbef07e47f055be76bd3ac4072e37443c7edaf880d10b68`.
- Checkpoint prefix ending at the last byte of attempt 447: 806,874 bytes.
  Its canonical `attempts[:448]` projection is 806,858 bytes with SHA-256
  `af95b6d184497f01d1c1c57ed59cc30b32794b87dfb800cc9198c13cfb0cfec2`.
- LIVE block `440..447`: 12,553 bytes,
  SHA-256 `7bf77cb3b19ecc86a18cd588720d11939ed85e8453cca94f0b8f2aeb1ec4b65f`.
- ACK block `440..447`: 5,136 bytes,
  SHA-256 `c8e04767572be123310691b15945b8daeec99b80cd7d2f8691d9a6302d85edbe`.
- Receipt 447 SHA-256:
  `4bd35326d57961c1ab063b360d40a58f92809b49c266a9874581e0b2f3b9ee71`.
  ACK 447 has selector generation 2,146 and SHA-256
  `28c90606e22c006284ad3142c712058eb5ed13836b9dda31ea2e564bbeabfccc`.

Only those exact prefixes are read. The checkpoint’s earlier `attempt_count`
header may advance as later attempts are appended, so a whole-prefix SHA is not
claimed. Canonical reconstruction, the exact raw attempt boundary, and the
pinned `attempts[:448]` projection exclude all r448+ attempt bodies.

## K chronology

The retained r415 maximum is
`711774902629044014609981440/122219388791774615347207253`
(`K = 2.4132442581270843`).

| Block | K | Strictly above r415 |
|---|---:|---|
| 416..423 | 2.3681018782407 | no |
| 424..431 | 2.37151353520703 | no |
| 432..439 | 2.34500330904272 | no |
| 440..447 | 2.463399808900144 | yes |

For `440..447`,
`K² = 255181887777173288960/42051359329170343059`; its exact increase over
r415 is
`772065475875505743970157557760/3156560154325162990572321723231`.
All four threshold guards are true and routing is GREEN. The next fixed fallback
is r479.

## Parent and accounting

The parent is the committed O1C-0195 source
`cafe25c5dbc57af6b7f7e23ec3f93d019c32cfdb`, including exact ancestry, tree,
blob, mode, byte-size, SHA-256, and capsule-contract validation. Parent live
regeneration is deliberately not executed because its older implementation
would read the current checkpoint beyond the r447 boundary.

The exact lineage LIVE/ACK replay contract is:

- parent: 22 calls, 5,161,214 LIVE bytes and 2,108,476 ACK bytes;
- current layer: one 703,109-byte LIVE pread and one 287,396-byte ACK pread;
- full lineage: 24 calls, 5,864,323 LIVE bytes and 2,395,872 ACK bytes,
  8,260,195 bytes combined;
- ACK validation: 3,288 parent plus 448 current occurrences = 3,736, covering
  448 unique sequences.

The current layer additionally performs one 806,874-byte checkpoint-boundary
pread. It never reads the PID manifest or inspects/signals a process.

## Sealed artifacts

- Capsule: 34,968 bytes, mode `0444`, SHA-256
  `94f400576e74dca215777607a6da6f77aaa321ab1e888d891aa06fbc04266a63`.
- Generator: 82,220 bytes, SHA-256
  `2a755c9d13ab07aaf1b1a1780bafd0060d33037d1e918edbd33cd6c3e1157ab4`.

## Commands

- `make preseal` runs compilation, Ruff, Pyright, and focused tests.
- `make write` atomically creates the immutable mode-0444 capsule and refuses
  replacement.
- `make all` runs the checks and verifies the already-sealed capsule exactly;
  it does not write or replace the artifact.
- `make status` reports resolved pins and accounting without filesystem,
  evidence, result-path, or process access.
