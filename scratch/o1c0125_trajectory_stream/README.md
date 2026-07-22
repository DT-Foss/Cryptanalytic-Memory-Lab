# O1C-0125 ChaCha20 trajectory stream

`chacha20_trajectory_stream` is a deterministic, multi-core, fixed-record
ChaCha20 trajectory producer for a continual learner. Workers generate indexed
samples concurrently into a bounded batch ring; one writer emits batches in
sample order. Output bytes are therefore identical across thread counts,
scheduling, ring sizes, and batch sizes.

Build and inspect:

```sh
c++ -std=c++17 -O3 -DNDEBUG -Wall -Wextra -Werror -pthread \
  scratch/o1c0125_trajectory_stream/chacha20_trajectory_stream.cpp \
  -o scratch/o1c0125_trajectory_stream/chacha20_trajectory_stream

scratch/o1c0125_trajectory_stream/chacha20_trajectory_stream --self-test
scratch/o1c0125_trajectory_stream/chacha20_trajectory_stream --describe
```

Finite default stream (double-round XOR deltas):

```sh
scratch/o1c0125_trajectory_stream/chacha20_trajectory_stream \
  --count 100000 --threads 8 > trajectories.bin
```

Continual bounded stream into a learner:

```sh
scratch/o1c0125_trajectory_stream/chacha20_trajectory_stream \
  --count 0 --threads 8 --ring-slots 16 --batch-records 64 |
  python3 gpu_consumer.py
```

Closing the downstream pipe is a clean stop for `--count 0`. The default ring
uses `2 * threads` slots. Occupied slots plus all worker-local batches are
hard-capped at 512 MiB.

Run the official-vector, independent-reference, determinism, pipe, and
throughput suite (the report retains metrics, not a generated corpus):

```sh
python3 scratch/o1c0125_trajectory_stream/verify_benchmark.py
```

Results are written to `scratch/o1c0125_trajectory_stream/REPORT.json`.

## Binary format v1

All integers and state words are little-endian. The stream starts with a
64-byte header:

| Offset | Type | Meaning |
|---:|---|---|
| 0 | `u8[8]` | `O1CTRJ1\0` |
| 8 | `u16` | version (`1`) |
| 10 | `u16` | header bytes (`64`) |
| 12 | `u16` | ChaCha rounds (`20`) |
| 14 | `u8` | granularity: quarter=`1`, double=`2` |
| 15 | `u8` | encoding: state=`0`, XOR delta=`1` |
| 16 | `u32` | checkpoint count: `80` or `10` |
| 20 | `u32` | fixed record bytes: `5304` or `824` |
| 24 | `u32` | flags (`0x1f`) |
| 28 | `u32` | reserved (`0`) |
| 32 | `u64` | deterministic seed |
| 40 | `u64` | first sample index |
| 48 | `u64` | sample count; `UINT64_MAX` means unbounded |
| 56 | `u32` | RNG id (`1`: indexed SplitMix64 derivation) |
| 60 | `u32` | reserved (`0`) |

Each fixed record is:

| Offset | Type | Meaning |
|---:|---|---|
| 0 | `u64` | sample index |
| 8 | `u8[32]` | key |
| 40 | `u8[12]` | nonce |
| 52 | `u32` | counter |
| 56 | `u32[16]` | absolute initial state |
| 120 | `u32[N][16]` | checkpoint states or chained XOR deltas |
| `120+64N` | `u32[16]` | absolute final feedforward state |

Quarter checkpoints follow the RFC order: four column quarter-rounds, then
four diagonal quarter-rounds, repeated ten times. Double checkpoints are after
each complete column+diagonal pair. For delta encoding, checkpoint 0 is XORed
against the initial state and each later checkpoint against its predecessor.
The feedforward block is always absolute.

`trajectory_reader.py` exposes a zero-copy NumPy dtype/batch iterator and a
checkpoint reconstruction helper suitable for a GPU input worker.
