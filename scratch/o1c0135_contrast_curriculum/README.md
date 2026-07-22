# O1C-0135 deterministic ChaCha20 contrast curriculum

O1C-0135 is a prelaunch-only, bounded native data source for continual O1
training. It extends the validated O1C-0125 trajectory contract with grouped
key contrasts while retaining standard RFC 8439 ChaCha20, the full twenty
rounds, and all eighty quarter-round stations. No corpus has to be retained:
sample `i` is a pure function of `(seed, curriculum layout, i)`.

The default group has 374 records:

| Members | Family | Construction |
|---:|---|---|
| 1 | anchor | deterministic uniform 256-bit anchor |
| 256 | single flip | anchor XOR each key coordinate exactly once |
| 32 | Gray | a 32-step Gray walk in a deterministic cyclic window |
| 32 | local | cyclic contiguous masks of width 2 through 8 |
| 16 | low-K | zero/one, repeated bit/byte/word, ramps and simple lane keys |
| 37 | uniform | independent uniform keys; 9.893% of the realized group |

`--uniform-fraction F` changes only the final uniform count. `F` is parsed as
an exact fixed-point decimal with at most six places, so layout is identical
across compilers and machines. The realized count is the nearest integer to
`337 * F / (1-F)`. The accepted range is `[0, 0.9]`.

## Build and bounded preflight

```sh
c++ -std=c++17 -O3 -DNDEBUG -Wall -Wextra -Werror -pthread \
  scratch/o1c0135_contrast_curriculum/chacha20_contrast_curriculum.cpp \
  -o /tmp/chacha20_contrast_curriculum

/tmp/chacha20_contrast_curriculum --self-test
/tmp/chacha20_contrast_curriculum --describe

python3 scratch/o1c0135_contrast_curriculum/verify_preflight.py
```

The verifier compiles into a temporary directory and performs only bounded
tests. It checks RFC vectors, every field in one complete curriculum group,
all eighty stations and the full feed-forward output against the independent
local ChaCha reference, thread/ring/batch invariance, arbitrary-index resume,
state and delta encodings, partial-group assembly, clean pipe closure,
throughput, resident memory and the 512-MiB pipeline guard. It writes
`PREFLIGHT.json`; it does not launch an MPS or continual-training run.

## Streaming and exact resume

```sh
/tmp/chacha20_contrast_curriculum \
  --count 0 --seed 0x1234 --uniform-fraction 0.10 \
  --threads 8 --ring-slots 16 --batch-records 64 |
  python3 continual_trainer.py
```

Closing the downstream pipe cleanly stops an unbounded producer. Workers fill
an ordered bounded ring; scheduling cannot alter output bytes. The maximum of
all occupied ring slots and all worker-local batches is checked before the
header is written and is hard-capped at 512 MiB.

Resume from the next committed record, including in the middle of a group:

```sh
/tmp/chacha20_contrast_curriculum \
  --first-index 123456789 --count 1000000 \
  --seed 0x1234 --uniform-fraction 0.10 > resumed.bin
```

For a fixed header configuration:

```text
group_id  = sample_index // group_size
member_id = sample_index %  group_size
anchor_id = group_id * group_size
```

Every record also carries its anchor key. A trainer can therefore use a
mid-group resumed record immediately, while `iter_contrast_groups` buffers no
more than one group. At the default layout that bound is 2,007,632 record
bytes (about 1.91 MiB). First and last groups are explicitly marked partial.

## Training and inference contract

The reader deliberately splits arrays into three namespaces:

- `public`: nonce, counter and the final 64-byte ChaCha20 output;
- `bookkeeping`: sample, group and member IDs;
- `labels`: key, anchor key, family/mask metadata, initial state and all
  internal quarter stations.

Key and internal states are legal teacher labels on generated build examples.
They are never inputs for an unknown target. `public_inference_arrays()` is
the mechanically restricted inference view and exposes only attacker-visible
nonce, counter and output. Group/family metadata describes the generated
training intervention and is likewise not target evidence.

The layout supports bounded objectives without an unbounded replay corpus:

- anchor-to-single output consistency and per-coordinate finite differences;
- Gray-neighbor consistency (successive members differ by exactly one bit);
- local multi-bit superposition/nonlinearity residuals;
- structured-to-uniform curriculum mixing;
- station-local forward, delta and reverse teacher losses;
- contrast/Jacobian summaries distilled into O1 state before the group leaves
  the one-group reader buffer.

## Binary format v1

All integers and state words are little-endian. The stream begins with a
128-byte header:

| Offset | Type | Meaning |
|---:|---|---|
| 0 | `u8[8]` | `O1CCUR1\0` |
| 8 | `u16` | version (`1`) |
| 10 | `u16` | header bytes (`128`) |
| 12 | `u16` | rounds (`20`) |
| 14 | `u8` | quarter granularity (`1`) |
| 15 | `u8` | state (`0`) or chained XOR delta (`1`) |
| 16 | `u32` | checkpoint count (`80`) |
| 20 | `u32` | fixed record bytes (`5368`) |
| 24 | `u32` | present-field flags (`0xff`) |
| 28 | `u32` | indexed curriculum RNG (`2`) |
| 32 | `u64` | seed |
| 40 | `u64` | first sample index |
| 48 | `u64` | count; `UINT64_MAX` means unbounded |
| 56 | `u32` | group size |
| 60 | `u32` | structured members (`337`) |
| 64..84 | `u32[6]` | anchor/single/Gray/local/low-K/uniform counts |
| 88 | `u32` | requested uniform fraction in parts per million |
| 92 | `u32` | realized uniform fraction in parts per million |
| 96 | `u64` | frozen layout ID |
| 104 | `u64` | generator buffer ceiling (`512 MiB`) |
| 112 | `u8[16]` | reserved zero |

Each 5368-byte fixed record is:

| Offset | Type | Meaning |
|---:|---|---|
| 0 | `u64` | sample index |
| 8 | `u64` | group ID |
| 16 | `u32` | member ID |
| 20 | `u8` | family: anchor/single/Gray/local/low-K/uniform = `0..5` |
| 21 | `u8` | family variant |
| 22 | `u16` | exact Hamming distance to anchor |
| 24 | `u16` | primary coordinate/pattern (`0xffff` if absent) |
| 26 | `u16` | secondary step/width (`0xffff` if absent) |
| 28 | `u32` | reserved zero |
| 32 | `u64` | anchor sample index |
| 40 | `u8[32]` | key label |
| 72 | `u8[32]` | anchor-key label |
| 104 | `u8[12]` | public nonce |
| 116 | `u32` | public counter |
| 120 | `u32[16]` | absolute initial state (training label) |
| 184 | `u32[80][16]` | quarter states or chained XOR deltas (labels) |
| 5304 | `u32[16]` | absolute standard ChaCha20 feed-forward output |

Quarter stations follow RFC order: four column quarter-rounds followed by
four diagonal quarter-rounds, repeated ten times. Delta checkpoint zero is
XORed against the initial state and every later checkpoint against its direct
predecessor. The final feed-forward output is always absolute.
