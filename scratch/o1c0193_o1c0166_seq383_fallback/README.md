# O1C-0193: O1C-0166 r383 fixed fallback

O1C-0193 seals the naturally reached absolute fallback at r383. The current
layer reads one exact 602,692-byte LIVE prefix containing the header and
receipts `0..383`, SHA-256
`c4283b5f0385d9650fdb2dec7b9b065883175fce5506af214307ff11b3b283f2`,
and one exact 246,308-byte ACK prefix containing ACKs `0..383`, SHA-256
`3f02380985d1a38aa2a0cc67f724af46668172f486c4f0e13073f52ca08cb1b2`.
Both are bounded `os.pread(fd, pinned_size, 0)` calls. Later appends are
outside the sealed stream prefixes.

The committed O1C-0192 parent is pinned at commit
`f1b1d847fad129a6404d6c0b86a978afd4bab124`, capsule SHA-256
`c8b9fa4e5c184b8d25cc784aaab527acb68611b080e5b8b00adfb8515b4840ed`,
and generator SHA-256
`6827f421c52ece04d6bf4d0d86aafa3130fa50e99a35be2874ca6a22d396a764`.
The ancestry, root-to-`scratch` tree path, capsule-directory tree, Git blob
OIDs/modes, local sizes and hashes, and byte-exact parent regeneration are
validated before the r383 layer.

## Exact event

The fixed fallback is the sole sealing trigger. Receipt 383 is status 0 with
native PID 42472, no adopted core, zero result-core width, no public model, and
observed selector generation 2081. Its exact 1,569-byte line has SHA-256
`b901dc16d08c33713ec9387eb9e63e0328962fe1df476bec73cd48e194ffe9b2`;
the exact 642-byte ACK line advances to generation 2082 and has SHA-256
`f6e5ac87f96283cef076658669e4a9020db2d230283f64102af818967370bcb5`.
The paired ACK timestamp is `2026-07-23T09:26:08+02:00`.

The final block `376..383` has:

- P/C `249824799/2048`, D/C `10267/8194`, and W/P
  `6380960711232363/35663782619014172`;
- RP `499649598/290717783`, RD `128194955/42104967`, and RW
  `488673387286211872508448281094/1303346276433015638437269697769`;
- K² `21350852577126030/4080220886509387`;
- K `2.2875246023047517`, binary64 `0x1.24cd9b2dd8df5p+1`;
- all K/RP/RD/RW guards true, hence GREEN.

It remains below the retained r247 maximum by exact K-squared delta
`-259288564735465664031794910/624551303303308947946620461`.
Every new disjoint block `352..359`, `360..367`, `368..375`, and `376..383`
is checked chronologically; none is a new maximum. Blocks `368..375` and
`376..383` are adjacent GREEN. Their adjacent-double-GREEN observation is a
descriptive breadcrumb only: it is not a sealing trigger, endpoint, causal or
recovery claim, or stop/switch authorization. If r383 had independently set a
new K maximum, the schema would represent the fixed fallback and predefined
new-maximum event as coevents, with neither mislabeled as the sole trigger.

The r359, r367, and r375 LIVE, ACK, checkpoint, block, receipt, ACK, and score
identities are checked as nested stable horizons. Their checkpoint projections
are respectively:

| Horizon | Attempts | Canonical bytes | SHA-256 |
|---:|---:|---:|---|
| 359 | 360 | 648,098 | `d222eb84b84c2d69158f761f6879ca9e63022cfd38a5646c67cc4ff9d7bba2a9` |
| 367 | 368 | 662,528 | `0db3a94021fb229099b6b2d5bac73b0075b61edd7326f2c07a99447e63113e37` |
| 375 | 376 | 676,965 | `bcda6b10f901ba459cd0b6ea9b7b34414a54d5c4b9c4eaad245dc5fec0a8e716` |

The r383 checkpoint is a semantically bounded `attempts[:384]` projection
after recursive duplicate-safe, non-finite-safe strict whole-current-file JSON
parsing: 691,395 canonical bytes, SHA-256
`4937fcf4014da8429a580027ffc6bc8b98f06b958b86d539eb416fd8a0b3c061`.
Valid later attempts do not enter the projection; malformed JSON and duplicate
keys at any depth fail closed. The next absolute fallback is r415.

## Eighteen-read accounting

Exact O1C-0192 regeneration contributes the first sixteen calls:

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

The full regeneration is nine LIVE calls / 3,867,966 bytes plus nine ACK calls
/ 1,579,908 bytes: 5,447,874 bytes across eighteen calls. Unique ACK coverage
is 384; validation performs 2,080 nested plus 384 current ACK occurrences,
2,464 total.

```sh
make preseal
make write
make all
make status
make verify
```

`make preseal` runs formatting, lint, Pyright, and all source/evidence tests
before publication; only the not-yet-applicable sealed-file comparison is
skipped. `make write` is the exclusive one-time publisher; it uses no-replace
atomic creation, fsyncs the file and directory, and seals mode `0444`. After
publication, `make all` repeats every check and performs byte-for-byte immutable
regeneration.

The sealed capsule is 29,426 bytes, mode `0444`, with SHA-256
`4ff7a25215d4eb7db40f632d7c5a183ff5edea93b04fb00184ec9b2a7c8b3ee2`.
Its embedded generator identity is 75,471 bytes with SHA-256
`41f2a7b97a7ed28c4983f556d2addc198e0e234e322d835f3da212305f6c01cf`.
No scientific or solver call, live-process inspection, signal, restart,
command, state mutation, stop/switch action, stage, or commit is performed.
