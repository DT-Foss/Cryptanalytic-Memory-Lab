"""Bounded NumPy reader for the O1C-0135 contrast trajectory stream."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator

import numpy as np


MAGIC = b"O1CCUR1\x00"
HEADER_BYTES = 128
RECORD_BYTES = 5368
CHECKPOINT_COUNT = 80
UNBOUNDED_COUNT = (1 << 64) - 1
LAYOUT_ID = 0x4F31433031333501
FRACTION_SCALE = 1_000_000
STRUCTURED_COUNT = 337
FAMILY_NAMES = {
    0: "anchor",
    1: "single_flip",
    2: "gray",
    3: "local",
    4: "low_k",
    5: "uniform",
}


class ContrastFormatError(ValueError):
    """The stream header, record order, or group metadata is malformed."""


@dataclass(frozen=True)
class ContrastHeader:
    version: int
    encoding: int
    seed: int
    first_index: int
    sample_count: int
    group_size: int
    structured_count: int
    anchor_count: int
    single_count: int
    gray_count: int
    local_count: int
    low_k_count: int
    uniform_count: int
    requested_uniform_fraction_ppm: int
    actual_uniform_fraction_ppm: int
    maximum_buffered_bytes: int

    @property
    def encoding_name(self) -> str:
        return {0: "state", 1: "delta"}[self.encoding]

    @property
    def unbounded(self) -> bool:
        return self.sample_count == UNBOUNDED_COUNT

    @property
    def group_record_bytes(self) -> int:
        return self.group_size * RECORD_BYTES

    @property
    def family_ranges(self) -> dict[str, range]:
        anchor_end = self.anchor_count
        single_end = anchor_end + self.single_count
        gray_end = single_end + self.gray_count
        local_end = gray_end + self.local_count
        low_k_end = local_end + self.low_k_count
        return {
            "anchor": range(0, anchor_end),
            "single_flip": range(anchor_end, single_end),
            "gray": range(single_end, gray_end),
            "local": range(gray_end, local_end),
            "low_k": range(local_end, low_k_end),
            "uniform": range(low_k_end, low_k_end + self.uniform_count),
        }


@dataclass(frozen=True)
class ContrastGroup:
    """One ordered group; edge groups can be partial after exact-index resume."""

    group_id: int
    rows: np.ndarray
    first_member: int
    end_member: int
    complete: bool


def _read_exact(stream: BinaryIO, size: int, *, allow_clean_eof: bool) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            if allow_clean_eof and remaining == size:
                return b""
            raise ContrastFormatError("curriculum stream ended inside a fixed unit")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _u16(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<H", raw, offset)[0]


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _u64(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", raw, offset)[0]


def _actual_fraction_ppm(uniform_count: int, group_size: int) -> int:
    return (uniform_count * FRACTION_SCALE + group_size // 2) // group_size


def read_header(stream: BinaryIO) -> ContrastHeader:
    raw = _read_exact(stream, HEADER_BYTES, allow_clean_eof=False)
    if raw[:8] != MAGIC:
        raise ContrastFormatError("curriculum magic differs")
    version = _u16(raw, 8)
    header_bytes = _u16(raw, 10)
    rounds = _u16(raw, 12)
    granularity = raw[14]
    encoding = raw[15]
    checkpoints = _u32(raw, 16)
    record_bytes = _u32(raw, 20)
    flags = _u32(raw, 24)
    rng_id = _u32(raw, 28)
    seed = _u64(raw, 32)
    first_index = _u64(raw, 40)
    sample_count = _u64(raw, 48)
    group_size = _u32(raw, 56)
    structured_count = _u32(raw, 60)
    anchor_count = _u32(raw, 64)
    single_count = _u32(raw, 68)
    gray_count = _u32(raw, 72)
    local_count = _u32(raw, 76)
    low_k_count = _u32(raw, 80)
    uniform_count = _u32(raw, 84)
    requested_ppm = _u32(raw, 88)
    actual_ppm = _u32(raw, 92)
    layout_id = _u64(raw, 96)
    maximum_buffered_bytes = _u64(raw, 104)
    if any(raw[112:]):
        raise ContrastFormatError("reserved header bytes are nonzero")
    if (
        version != 1
        or header_bytes != HEADER_BYTES
        or rounds != 20
        or granularity != 1
        or encoding not in (0, 1)
        or checkpoints != CHECKPOINT_COUNT
        or record_bytes != RECORD_BYTES
        or flags != 0xFF
        or rng_id != 2
        or layout_id != LAYOUT_ID
        or maximum_buffered_bytes != 512 << 20
        or structured_count != STRUCTURED_COUNT
        or anchor_count != 1
        or single_count != 256
        or gray_count != 32
        or local_count != 32
        or low_k_count != 16
        or group_size != structured_count + uniform_count
        or requested_ppm > 900_000
        or actual_ppm != _actual_fraction_ppm(uniform_count, group_size)
    ):
        raise ContrastFormatError("curriculum header differs from format v1")
    denominator = FRACTION_SCALE - requested_ppm
    expected_uniform = (
        structured_count * requested_ppm + denominator // 2
    ) // denominator
    if uniform_count != expected_uniform:
        raise ContrastFormatError("uniform fraction differs from fixed group layout")
    if (
        sample_count != UNBOUNDED_COUNT
        and sample_count
        and first_index > UNBOUNDED_COUNT - (sample_count - 1)
    ):
        raise ContrastFormatError("finite sample index range wraps uint64")
    return ContrastHeader(
        version=version,
        encoding=encoding,
        seed=seed,
        first_index=first_index,
        sample_count=sample_count,
        group_size=group_size,
        structured_count=structured_count,
        anchor_count=anchor_count,
        single_count=single_count,
        gray_count=gray_count,
        local_count=local_count,
        low_k_count=low_k_count,
        uniform_count=uniform_count,
        requested_uniform_fraction_ppm=requested_ppm,
        actual_uniform_fraction_ppm=actual_ppm,
        maximum_buffered_bytes=maximum_buffered_bytes,
    )


def record_dtype() -> np.dtype:
    dtype = np.dtype(
        [
            ("sample_index", "<u8"),
            ("group_id", "<u8"),
            ("member_id", "<u4"),
            ("family", "u1"),
            ("variant", "u1"),
            ("hamming_to_anchor", "<u2"),
            ("primary_coordinate", "<u2"),
            ("secondary_parameter", "<u2"),
            ("reserved", "<u4"),
            ("anchor_sample_index", "<u8"),
            ("key", "u1", (32,)),
            ("anchor_key", "u1", (32,)),
            ("nonce", "u1", (12,)),
            ("counter", "<u4"),
            ("initial", "<u4", (16,)),
            ("checkpoints", "<u4", (CHECKPOINT_COUNT, 16)),
            ("feedforward", "<u4", (16,)),
        ],
        align=False,
    )
    if dtype.itemsize != RECORD_BYTES:
        raise ContrastFormatError("NumPy record dtype size differs from format")
    return dtype


def _validate_order(batch: np.ndarray, header: ContrastHeader, next_index: int) -> None:
    rows = len(batch)
    indices = batch["sample_index"]
    expected = np.asarray(
        [next_index + offset for offset in range(rows)], dtype=np.uint64
    )
    if not np.array_equal(indices, expected):
        raise ContrastFormatError("sample indices are not the ordered resume range")
    groups = indices // np.uint64(header.group_size)
    members = indices % np.uint64(header.group_size)
    if not np.array_equal(batch["group_id"], groups):
        raise ContrastFormatError("group id differs from sample index")
    if not np.array_equal(batch["member_id"], members.astype(np.uint32)):
        raise ContrastFormatError("member id differs from sample index")
    if not np.array_equal(
        batch["anchor_sample_index"], groups * np.uint64(header.group_size)
    ):
        raise ContrastFormatError("anchor sample index differs from group id")
    if np.any(batch["reserved"] != 0):
        raise ContrastFormatError("reserved record metadata is nonzero")
    boundaries = header.family_ranges
    expected_families = np.full(rows, 5, dtype=np.uint8)
    expected_families[members < boundaries["low_k"].stop] = 4
    expected_families[members < boundaries["local"].stop] = 3
    expected_families[members < boundaries["gray"].stop] = 2
    expected_families[members < boundaries["single_flip"].stop] = 1
    expected_families[members < boundaries["anchor"].stop] = 0
    if not np.array_equal(batch["family"], expected_families):
        raise ContrastFormatError("family id differs from member layout")


def iter_numpy_batches(
    stream: BinaryIO,
    header: ContrastHeader,
    *,
    batch_records: int = 256,
) -> Iterator[np.ndarray]:
    """Yield zero-copy fixed-record batches while validating ordered metadata."""

    if isinstance(batch_records, bool) or not isinstance(batch_records, int):
        raise ContrastFormatError("batch_records must be an integer")
    if batch_records < 1:
        raise ContrastFormatError("batch_records must be positive")
    dtype = record_dtype()
    remaining = None if header.unbounded else header.sample_count
    next_index = header.first_index
    while remaining is None or remaining:
        rows = batch_records if remaining is None else min(batch_records, remaining)
        payload = _read_exact(
            stream,
            rows * RECORD_BYTES,
            allow_clean_eof=remaining is None,
        )
        if not payload:
            return
        batch = np.frombuffer(payload, dtype=dtype, count=rows)
        _validate_order(batch, header, next_index)
        yield batch
        next_index += rows
        if remaining is not None:
            remaining -= rows


def reconstruct_states(batch: np.ndarray, header: ContrastHeader) -> np.ndarray:
    """Return `[batch, initial+80 stations, 16]` absolute uint32 states."""

    if batch.dtype != record_dtype() or batch.ndim != 1:
        raise ContrastFormatError("batch dtype differs from curriculum format")
    states = np.empty((len(batch), CHECKPOINT_COUNT + 1, 16), dtype=np.uint32)
    states[:, 0, :] = batch["initial"]
    if header.encoding == 0:
        states[:, 1:, :] = batch["checkpoints"]
    else:
        for checkpoint in range(CHECKPOINT_COUNT):
            states[:, checkpoint + 1, :] = np.bitwise_xor(
                states[:, checkpoint, :], batch["checkpoints"][:, checkpoint, :]
            )
    return states


def contrast_masks(batch: np.ndarray) -> np.ndarray:
    """Return each key's 256-bit XOR mask relative to its in-record anchor."""

    if batch.dtype != record_dtype() or batch.ndim != 1:
        raise ContrastFormatError("batch dtype differs from curriculum format")
    return np.bitwise_xor(batch["key"], batch["anchor_key"])


def public_inference_arrays(batch: np.ndarray) -> dict[str, np.ndarray]:
    """Expose only attacker-visible ChaCha inputs/output; no key or trajectory."""

    if batch.dtype != record_dtype() or batch.ndim != 1:
        raise ContrastFormatError("batch dtype differs from curriculum format")
    return {
        "nonce": batch["nonce"],
        "counter": batch["counter"],
        "output": batch["feedforward"],
    }


def training_arrays(
    batch: np.ndarray, header: ContrastHeader
) -> dict[str, dict[str, np.ndarray]]:
    """Separate public tensors, bookkeeping, and training-only labels."""

    return {
        "public": public_inference_arrays(batch),
        "bookkeeping": {
            "sample_index": batch["sample_index"],
            "group_id": batch["group_id"],
            "member_id": batch["member_id"],
        },
        "labels": {
            "key": batch["key"],
            "anchor_key": batch["anchor_key"],
            "family": batch["family"],
            "variant": batch["variant"],
            "hamming_to_anchor": batch["hamming_to_anchor"],
            "primary_coordinate": batch["primary_coordinate"],
            "secondary_parameter": batch["secondary_parameter"],
            "states": reconstruct_states(batch, header),
            "contrast_mask": contrast_masks(batch),
        },
    }


def _owned_rows(chunks: list[np.ndarray]) -> np.ndarray:
    if len(chunks) == 1:
        return chunks[0].copy()
    return np.concatenate(chunks)


def iter_contrast_groups(
    stream: BinaryIO,
    header: ContrastHeader,
    *,
    batch_records: int = 256,
) -> Iterator[ContrastGroup]:
    """Yield at most one buffered group; resume edge groups are marked partial."""

    current_group: int | None = None
    first_member = 0
    end_member = 0
    chunks: list[np.ndarray] = []

    def finish() -> ContrastGroup:
        if current_group is None or not chunks:
            raise ContrastFormatError("internal empty group assembly")
        rows = _owned_rows(chunks)
        complete = first_member == 0 and end_member == header.group_size
        return ContrastGroup(
            group_id=current_group,
            rows=rows,
            first_member=first_member,
            end_member=end_member,
            complete=complete,
        )

    for batch in iter_numpy_batches(stream, header, batch_records=batch_records):
        position = 0
        while position < len(batch):
            group_id = int(batch["group_id"][position])
            member_id = int(batch["member_id"][position])
            take = min(len(batch) - position, header.group_size - member_id)
            if current_group is not None and group_id != current_group:
                yield finish()
                chunks = []
                current_group = None
            if current_group is None:
                current_group = group_id
                first_member = member_id
                end_member = member_id
            if member_id != end_member:
                raise ContrastFormatError("group members are not contiguous")
            chunks.append(batch[position : position + take])
            end_member += take
            position += take
            if end_member == header.group_size:
                yield finish()
                chunks = []
                current_group = None
    if current_group is not None:
        yield finish()


__all__ = [
    "CHECKPOINT_COUNT",
    "ContrastFormatError",
    "ContrastGroup",
    "ContrastHeader",
    "FAMILY_NAMES",
    "HEADER_BYTES",
    "MAGIC",
    "RECORD_BYTES",
    "contrast_masks",
    "iter_contrast_groups",
    "iter_numpy_batches",
    "public_inference_arrays",
    "read_header",
    "record_dtype",
    "reconstruct_states",
    "training_arrays",
]
