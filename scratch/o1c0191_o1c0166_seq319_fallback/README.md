# O1C-0191: O1C-0166 r319 fixed fallback

O1C-0191 seals the naturally reached absolute fallback at r319. The current
layer reads one exact 502,270-byte LIVE prefix containing the header and
receipts `0..319`, SHA-256
`ff75bf871546d84802e9d0242445977963e8e631f7d708ac2b77aec6ced5a66e`,
and one exact 205,220-byte ACK prefix containing ACKs `0..319`, SHA-256
`b0b3e9bfe283c8585d5b935b084be1a0636bbe54e7044cc4c7faa3c3c75a5190`.
Both are bounded `os.pread(fd, pinned_size, 0)` calls. Later stream appends are
outside the sealed prefixes; mutation, truncation, malformed framing, file
replacement, and symlinks fail closed.

The committed O1C-0190 parent is pinned at commit
`df3b53b01059a49c1727c21b04010ef9e4f84e6b`, capsule SHA-256
`a8700eaae06ff4deeca476a1f3b8539ce08eba905a37cbe1d4f1c42794fb58b4`,
and generator SHA-256
`1ebd7aa7998f49c440a30e24dac38a64a320e7074ec624aedd47e5494ec1c79b`.
The ancestry, root-to-`scratch` tree path, capsule-directory tree, Git blob
OIDs/modes, local sizes and hashes, and byte-exact parent regeneration are
validated before the r319 layer.

## Exact event

The fixed fallback is the sole sealing trigger. Receipt 319 is status 0 with
native PID 42472, no adopted core, zero result-core width, no public model, and
observed selector generation 2017. Its exact 1,569-byte line has SHA-256
`931ff7b50f816f378b0d040589a03613dd31d6c53aa5c35cd94f007d9739c81a`;
the exact 642-byte ACK line advances to generation 2018 and has SHA-256
`ee893adc36667129cc62b9fb49b6ede157fa0c680fc5e76e096d362c8f0eb8d2`.

The final block has:

- K² `269354821551143177820250/53066710218926868582477`;
- K `2.252948656187314`, binary64 `0x1.20609f1ef2220p+1`;
- RP `2049887156302/1191070756951`;
- RD `131399828875/44553784827`;
- RW `6476859957265873710879929541594/16532152824792113398451608878013`;
- all K/RP/RD/RW guards true, hence GREEN.

It remains below the retained r247 maximum by exact K-squared delta
`-1134360877014129101876754850250/1982625307422616518183054614523`.
Every new disjoint block `288..295`, `296..303`, `304..311`, and `312..319`
is checked chronologically; none is a new maximum. Block `312..319` is repeat
GREEN, but the immediately preceding block `304..311` is NOT_GREEN solely on
RP. Therefore no adjacent-double-GREEN breadcrumb fires. Repeat GREEN is
descriptive only: it is not a sealing trigger, endpoint, causal or recovery
claim, or stop/switch authorization.

The nested r311 LIVE, ACK, checkpoint, `304..311` block, receipt and ACK
identities are checked independently. The r319 checkpoint is a semantically
bounded `attempts[:320]` projection after strict whole-current-file JSON
parsing: 575,916 canonical bytes, SHA-256
`5ce29e0125071ac3ee89ff0ac2361feb451aca820e2173e0f667c8f498817c04`.
Valid later attempts do not enter the projection; malformed current JSON fails
closed. Duplicate object keys at any nesting depth and non-finite numeric
constants also fail closed. The next absolute fallback is r351.

## Fourteen-read accounting

Exact O1C-0190 regeneration contributes the first twelve calls:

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

The full regeneration is seven LIVE calls / 2,712,794 bytes plus seven ACK
calls / 1,107,836 bytes: 3,820,630 bytes across fourteen calls. Unique ACK
coverage is 320; validation performs 1,408 nested plus 320 current ACK
occurrences, 1,728 total.

```sh
make all
make status
make verify
```

`make all` runs formatting, lint, Pyright, semantic and exact-call tests, then
byte-for-byte immutable regeneration. `make write` is the exclusive one-time
publisher.

The sealed capsule is 22,615 bytes, mode `0444`, with SHA-256
`1b47f8855d1da666f72305dd8cfc30d47af919c26fa2396f309c77f12e08f1c5`.
No scientific or solver call, live-process inspection, signal, restart,
command, state mutation, stop/switch action, stage, or commit is performed.
