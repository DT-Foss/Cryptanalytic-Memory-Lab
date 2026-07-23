# O1C-0198 r463 sole strict-K event

O1C-0198 seals receipt 463 because block `456..463` is the first strict K
maximum above the retained r447 value. This is the sole sealing trigger. The
fixed fallback remains r479, and no terminal/SAT, core, recovery, public model,
stop, switch, signal, or process action is present.

## Exact boundaries

- LIVE header plus `r0..r463`: 728,213 bytes, 465 lines,
  SHA-256 `03d055fa29b900702792355de4061a6c39e3ae312f041f0c44090029c7b0c237`.
- ACK `r0..r463`: 297,668 bytes, 464 lines,
  SHA-256 `d18da4ae75c810157462035933ea62c5890d8cdc212bb1226cb0165b1052383c`.
- Checkpoint prefix ending after attempt 463: 835,734 bytes.
  Canonical `attempts[:464]`: 835,718 bytes, SHA-256
  `2cea94148f6f4502080e408a20db3994b5c7002061bc9df0d2e890f8e985864f`.
- LIVE block `456..463`: 12,552 bytes, SHA-256
  `80f0515e8048568050fd5e0cc86758be521a0a8bbf952459785e4874b15e8cdd`.
- ACK block `456..463`: 5,136 bytes, SHA-256
  `a5adbb471df47ce582af1d43aa14e2bfe66ceaa59748f16e6d0070eaf62ee9ff`.

The r455 stable snapshot is independently pinned at LIVE 715,661 bytes, ACK
292,532 bytes, checkpoint raw boundary 821,305, and canonical projection
821,289 bytes. Its K² remains below the r447 maximum.

## Score and lineage

The new score is
`K² = 548851196195577490324480/85893078849884279259183`,
`K = 2.5278320875425995`. Its exact increase above r447 is
`237805621427726267767792640/739453515818653760142306447`.
All guards are true and routing is GREEN.

The committed parent is O1C-0196 commit
`084281996291b8880edc99ef9d8b0c1c6a28ba3c`, validated through its exact
commit ancestry, trees, blobs, modes, sizes, SHA-256 values, and capsule
contract.

The full lineage LIVE/ACK replay contract is 26 calls: 6,592,536 LIVE bytes and
2,693,540 ACK bytes, 9,286,076 bytes combined. ACK validation is 4,200
occurrences over 464 unique sequences. The current layer separately performs
one 835,734-byte checkpoint-boundary pread. It does not read the PID manifest or
inspect/signal any process.

## Commands

- `make preseal` runs compilation, Ruff, Pyright, and focused tests.
- `make write` atomically creates the mode-0444 capsule and refuses replacement.
- `make all` performs exact sealed-capsule regeneration and verification.
- `make status` reports pins and accounting without evidence or process access.

## Sealed artifacts

- `O1C0198_O1C0166_SEQ463_KMAX_20260723.json`: 24,014 bytes, mode 0444,
  SHA-256 `9be5d8c3181e4e44a3d7f95dd016617c4c1641d48b4cfc205dd232d1f37f6455`.
- `generate_checkpoint.py`: 62,394 bytes, SHA-256
  `ad02e92859a0fd530e7213f891ae2758b99180708f7f4e46e4d5ed2738f8823b`.

The final verification passes Ruff formatting and linting, Pyright with zero
diagnostics, all 14 focused tests, and exact capsule regeneration.
