# O1C-0190: O1C-0166 r287 fixed fallback

O1C-0190 seals the naturally reached absolute fallback at r287. The current
layer reads one exact 452,061-byte LIVE prefix containing the header and
receipts `0..287`, SHA-256
`f11ae697862af247ec4906c2872e7a9abe346000be3abe949dc4f9c3c20da262`,
and one exact 184,676-byte ACK prefix containing ACKs `0..287`, SHA-256
`4ca78670b3ef8b58e183b585c538d40d4427ec2da1e1d68f32e7644d07bda0ad`.
Both are bounded `os.pread(fd, pinned_size, 0)` calls. Later stream appends are
outside the sealed prefixes; mutation, truncation, framing changes, file
replacement, and symlinks fail closed.

The committed O1C-0189 parent is pinned at commit
`d417fee8fcc56a0c9302b7aa38a429cfa155de12`, capsule SHA-256
`97f6f0f4389798d8fbc65eed708c5647bfb17c36a96581679f626295f92d79c4`,
and generator SHA-256
`aee22c13392e005ff64823ad505c4f459c794020c791e587c8649bd8b41db449`.
The full ancestry, root-to-`scratch` tree path, capsule-directory tree, Git
blob OIDs/modes, local sizes and hashes, and exact parent regeneration are
validated before the r287 layer.

## Exact event

The fixed fallback is the sole sealing trigger. Receipt 287 is status 0 with
native PID 42472, no adopted core, zero result-core width, no public model, and
observed selector generation 1985. Its exact 1,569-byte line has SHA-256
`25ebda894a3846bb34a2e2a8c67062f542665c19f33e6ef97ff5ea074a73c8b3`;
the exact 642-byte ACK line advances to generation 1986 and has SHA-256
`65ede1f7fe67908e74f2aca8dbc5c4aae58ff330bfeb5ef805a1410a159f6113`.

The final block has:

- K² `199485339118097760788480/39839371859827316107599`;
- K `2.2376865449562344`, binary64 `0x1.1e6c8340a4a43p+1`;
- RP `1899547270430/1191070756951`;
- RD `105017307136/33448367049`;
- RW `1020821833032527181256387307367/2545614157504373812637697418372`;
- all K/RP/RD/RW guards true, hence GREEN.

It remains below the retained r247 maximum by exact K-squared delta
`-953624068728980410532046868480/1488438732215636497268690131401`.
Every new disjoint block `256..263`, `264..271`, `272..279`, and `280..287`
is checked chronologically; none is a new maximum. Blocks `272..279` and
`280..287` are adjacent GREEN windows, so the positive productive-compounding
breadcrumb is recorded descriptively. It is not a sealing trigger, endpoint,
causal claim, recovery claim, or stop/switch authorization.

The nested r279 LIVE, ACK, checkpoint, and `272..279` block identities are
checked independently. The r287 checkpoint is a semantically bounded
`attempts[:288]` projection after strict whole-current-file JSON parsing:
518,175 canonical bytes, SHA-256
`56050f9e6dba8915e5ef8cc83b25d7778fd8b097c1330c6ac511ff51ee43195a`.
Valid later attempts do not enter the projection; malformed current JSON fails
closed. The next absolute fallback is r319.

## Twelve-read accounting

Exact O1C-0189 regeneration contributes:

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

The full regeneration is six LIVE calls / 2,210,524 bytes plus six ACK calls /
902,616 bytes: 3,113,140 bytes across twelve calls. Unique ACK coverage is
288; validation performs 1,120 nested plus 288 current ACK occurrences, 1,408
total.

```sh
make all
make status
make verify
```

`make all` runs formatting, lint, Pyright, semantic and exact-call tests, then
byte-for-byte immutable regeneration. `make write` is the exclusive one-time
publisher.

The sealed capsule is 22,101 bytes, mode `0444`, with SHA-256
`a8700eaae06ff4deeca476a1f3b8539ce08eba905a37cbe1d4f1c42794fb58b4`.
No scientific or solver call, live-process inspection, signal, restart,
command, state mutation, stop/switch action, stage, or commit is performed.
