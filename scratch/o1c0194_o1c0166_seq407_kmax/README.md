# O1C-0194: O1C-0166 r407 strict new-K event

O1C-0194 seals the first chronological strict K-maximum after O1C-0193. The
current layer reads one exact 640,348-byte LIVE prefix containing the header
and receipts `0..407`, SHA-256
`59bdba290f992755358012127d5058a6e3f22b71f581471f4122c082d38de63e`,
and one exact 261,716-byte ACK prefix containing ACKs `0..407`, SHA-256
`4fad6f69d6eb0eef44921ab2749ec6a690e3d314fea676f8ca770cf5431e9636`.
Both use bounded `os.pread(fd, pinned_size, 0)`. Later r415 evidence is outside
these sealed prefixes and is not part of O1C-0194.

The committed O1C-0193 parent is pinned at commit
`3d71c6de67e302aebab725d0b042003cf1cff83a`, capsule blob
`362c36ef702d042138625c91e14706c5b81e26e4` and SHA-256
`4ff7a25215d4eb7db40f632d7c5a183ff5edea93b04fb00184ec9b2a7c8b3ee2`,
and generator blob `c852780a13e1f04107a3f661217d953e989d629f` and SHA-256
`41f2a7b97a7ed28c4983f556d2addc198e0e234e322d835f3da212305f6c01cf`.
The commit ancestry, root-to-`scratch` tree path, capsule-directory tree, Git
blob modes, local sizes and hashes, and byte-exact parent regeneration are
validated before the r407 layer.

## Exact event

Receipt 407 is status 0 with native PID 42472, active generation `0→0`, no
adopted core, zero result-core width and mask, and no public model. Its exact
1,569-byte line has SHA-256
`bdafa8a7f93b6d119d3269589df08f1d512b715263e270bfa48e98b8958bcd1f`;
the exact 642-byte ACK line advances selector generation 2105→2106 and has
SHA-256
`91e752f39c8858c1baf7880105e9ba36977b1bcdf864df161adbcd6e9b59b014`.
The paired ACK timestamp is `2026-07-23T10:01:42+02:00`.

The final block `400..407` has:

- P/C `960517995/8192`, D/C `37082417/33579008`, and W/P
  `13720401281458477/73561089036432383`;
- RP `960517995/581435566`, RD `2152329709752320/623051242703349`, and RW
  `222759016672020220207165242023112/569923313299739987261912242466917`;
- K² `344558569565038392166400/60377358658037515985089`;
- K `2.3888807614847307`, binary64 `0x1.31c6d8444f6c6p+1`;
- all K/RP/RD/RW guards true, hence GREEN.

It strictly exceeds the retained r247 maximum by exact K-squared delta
`132689877505475494613957273600/2255758436445580976681394143911`.
The earlier blocks `384..391` and `392..399` are regenerated chronologically
at K `2.3646125710450447` and `2.3356921261642576`; both remain strictly below
the old maximum. Therefore `400..407` is the sole predefined new-K trigger.
There is no fixed-fallback, terminal/SAT, core, or model coevent. The adjacent
GREEN observation is descriptive only and authorizes no recovery, stop, or
switch.

The fixed fallback at r415 remains pending and is not reset by the r407
maximum. If reached, the subsequent absolute fallback is r447.

## Bounded checkpoint and nested horizons

The r391 and r399 LIVE, ACK, checkpoint, block, receipt, ACK, and score
identities are validated as nested stable horizons:

| Horizon | LIVE bytes | ACK bytes | Attempts | Projection bytes | Projection SHA-256 |
|---:|---:|---:|---:|---:|---|
| 391 | 615,244 | 251,444 | 392 | 705,828 | `617daec89e317a04e444304082cc129354b7042923615b1fe96f4b33d5831bf5` |
| 399 | 627,796 | 256,580 | 400 | 720,257 | `894d01f8d5207d08b719bebfb14fda032e1daa83783c12a9ef2273b7b060f50f` |

The r407 checkpoint is a deterministic `attempts[:408]` projection after
recursive duplicate-safe, non-finite-safe strict parsing of the whole current
file: 734,690 canonical bytes, SHA-256
`2de895be6b0744b07294426dcf883746dd251451b635a836039f6e10d66c0da5`.
The recorded raw event-time boundary was 734,706 bytes. Valid later attempts
are excluded from the projection; malformed JSON, recursive duplicate keys,
non-finite values, and booleans substituted for numeric zero fail closed.

## Twenty-read accounting

Exact O1C-0193 regeneration contributes the first eighteen calls:

| Ordinal | Stream | Bytes | Offset |
|---:|---|---:|---:|
| 1 | LIVE | 301,543 | 0 |
| 2 | ACK | 123,044 | 0 |
| 3 | LIVE | 314,079 | 0 |
| 4 | ACK | 128,180 | 0 |
| 5 | LIVE | 351,687 | 0 |
| 6 | ACK | 143,588 | 0 |
| 7 | LIVE | 389,301 | 0 |
| 8 | ACK | 158,996 | 0 |
| 9 | LIVE | 401,853 | 0 |
| 10 | ACK | 164,132 | 0 |
| 11 | LIVE | 452,061 | 0 |
| 12 | ACK | 184,676 | 0 |
| 13 | LIVE | 502,270 | 0 |
| 14 | ACK | 205,220 | 0 |
| 15 | LIVE | 552,480 | 0 |
| 16 | ACK | 225,764 | 0 |
| 17 | LIVE | 602,692 | 0 |
| 18 | ACK | 246,308 | 0 |
| 19 | LIVE | 640,348 | 0 |
| 20 | ACK | 261,716 | 0 |

Full regeneration is ten LIVE calls / 4,508,314 bytes plus ten ACK calls /
1,841,624 bytes: 6,349,938 bytes across twenty calls. Unique ACK coverage is
408; validation performs 2,464 nested plus 408 current ACK occurrences, 2,872
total.

```sh
make preseal
make write
make all
make status
make verify
```

`make preseal` runs compilation, formatting, lint, Pyright, source validation,
semantic tests, and exact-read tests before publication. `make write` is the
exclusive one-time publisher and uses no-replace atomic creation, fsync, and
mode `0444`. After publication, `make all` repeats every check and performs
byte-for-byte immutable regeneration.

The sealed capsule is 28,262 bytes, mode `0444`, with SHA-256
`f733263baeec59db5f008ace5aa3c0e7d6268f2f0fdd7b6de44bd26e4df0b43b`.
Its embedded generator identity is 74,996 bytes with SHA-256
`79681399c6c3fc5989ddba23f2e70fdad21ec060aa9e2ec2a87c973e608ffa09`.
No scientific or solver call, live-process inspection, signal, command,
evidence mutation, process-state mutation, stop/switch action, stage, or
commit is performed.
