# O1C-0199 r479 fixed fallback

O1C-0199 seals receipt 479 because it is the mandatory fixed fallback. The
only optional coevent was a strict K maximum on block `472..479`; its audited
K² remains below the retained r463 maximum, so the selected branch is
fallback-only. The next fixed or terminal observation is r511.

No terminal/SAT, core, recovery, public model, stop, switch, signal, or process
action is present.

## Exact committed parent

The generator pins O1C-0198 commit
`26a51025edf8a3ec5dbcda3b58099d7a530591cd`, its 22-commit linear ancestry
through O1C-0183, root tree, `scratch` tree, capsule-directory tree, blob IDs,
Git modes, local byte sizes, SHA-256 values, and semantic capsule contract.

- Capsule: 24,014 bytes, SHA-256
  `9be5d8c3181e4e44a3d7f95dd016617c4c1641d48b4cfc205dd232d1f37f6455`.
- Generator: 62,394 bytes, SHA-256
  `ad02e92859a0fd530e7213f891ae2758b99180708f7f4e46e4d5ed2738f8823b`.
- Parent lineage: 26 LIVE/ACK preads, 6,592,536 LIVE bytes, 2,693,540 ACK
  bytes, and 9,286,076 combined bytes.
- Parent ACK validation: 4,200 occurrences over 464 unique sequences.

## Exact r479 boundaries

- LIVE header plus `r0..r479`: 753,317 bytes, 481 lines, SHA-256
  `4243afaf0edfc3f3bf005938cc9397973a68934272cac486ca137b0c22f7b208`.
- ACK `r0..r479`: 307,940 bytes, 480 lines, SHA-256
  `1a6f19aebf2e9530aa32e7a62c6fc1b64c6063b75c9a25aafedc5dffdc0185de`.
- Checkpoint raw boundary ending after attempt 479: 864,602 bytes.
  Canonical `attempts[:480]`: 864,586 bytes, SHA-256
  `5268aae7289f0c7ded9f7f78e3e35b0673dce73026c9939344e747fec5d10795`.
- LIVE block `472..479`: 12,552 bytes, SHA-256
  `dd97bced436b0d19eeb31edb600eb9b99962460839976a2044bdcd4839fbb969`.
- ACK block `472..479`: 5,136 bytes, SHA-256
  `8b933fd502ab3e1a3351f66ff904a49bf2c35b0cbc35bfd7c87ba0c396d92450`.
- Receipt 479: 1,569 bytes, SHA-256
  `a48d9a452df8e3fbf54c772745ea414f2d364f07b4966ab55e9f1c9f62eea4ee`,
  generation 2177.
- ACK 479: 642 bytes, SHA-256
  `4a9fd5a60a887c2af3f3ef29a1ad3f1d022af0b09deb0da21d08229bcabc9ab9`,
  generation 2178, recorded at `2026-07-23T11:47:33+02:00`.

The generator performs exactly one bounded pread for each current LIVE, ACK,
and checkpoint prefix. It never reads r480 or later, reads no PID manifest, and
does not inspect or signal a process.

## Stable r471 and selected score

The stable r471 boundary is independently pinned at LIVE 740,765 bytes, ACK
302,804 bytes, checkpoint raw boundary 850,168, and canonical projection
850,152 bytes. The supplied r471 receipt digest omitted its final hex digit;
the authorized r479-bounded prefix completes it as
`7858373f6a2f70685efc638c9dcf9b889c944f891c08510ee9c3f84e7e91d1b6`.

The selected r479 score is:

- `P = 988410103/8192`
- `D = 36938105/33562624`
- `W = 4328461447474102/23709642208911447`
- `RP = 988410103/581435566`
- `RD = 105017307136/30296633721`
- `RW = 23425063547402444312744585882704/61231093874289045489508581060751`
- `K² = 51900083681538197504/8807770187732160543`
- `K = 2.4274541842779676` (`0x1.36b6d1970190bp+1`)

All guards pass and routing is GREEN. The exact K² delta from the retained r463
maximum is
`-315623728869013992867350987776/634545513066060949025004773643`,
so no strict-K coevent fires.

## Lineage accounting

The current layer adds one 753,317-byte LIVE pread and one 307,940-byte ACK
pread to the committed parent:

| Replay contract | LIVE calls / bytes | ACK calls / bytes | Combined |
|---|---:|---:|---:|
| O1C-0198 lineage | 13 / 6,592,536 | 13 / 2,693,540 | 9,286,076 |
| Current O1C-0199 | 1 / 753,317 | 1 / 307,940 | 1,061,257 |
| Full O1C-0199 | 14 / 7,345,853 | 14 / 3,001,480 | 10,347,333 |

ACK validation is 4,680 occurrences (`4,200 + 480`) over 480 unique sequences.
The separate 864,602-byte checkpoint-boundary pread is not counted among the
28 LIVE/ACK calls.

## Commands

- `make preseal` runs compilation, Ruff, Pyright, focused tests, and the
  arithmetic-only status report.
- `make write` atomically creates the mode-0444 capsule and refuses replacement.
- `make all` performs exact sealed-capsule regeneration and verification.
- `make status` reports resolved pins and accounting without evidence, Git,
  result-file, PID, or process access.

## Sealed artifacts

- `O1C0199_O1C0166_SEQ479_FALLBACK_20260723.json`: 24,627 bytes, mode 0444,
  SHA-256 `be7b04e922e3f7c04bd00fec63bcc6f1cf0b4adfc467ab59f5ea60d224ecad65`.
- `generate_checkpoint.py`: 74,981 bytes, SHA-256
  `6f9a5dbd3697c8436514d55fcf5b25cf3bf40f4ddfa0ff3be3efa92df318ace5`.

Final verification passes Ruff formatting and linting, Pyright with zero
diagnostics, all 19 focused tests, and exact immutable regeneration.
