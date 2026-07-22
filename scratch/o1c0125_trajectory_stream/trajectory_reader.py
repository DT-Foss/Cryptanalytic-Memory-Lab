"""Zero-copy NumPy reader for the O1C-0125 fixed-record trajectory stream."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import BinaryIO, Iterator

import numpy as np


MAGIC = b"O1CTRJ1\x00"
HEADER_STRUCT = struct.Struct("<8sHHHBBIIIIQQQII")
HEADER_BYTES = 64
UNBOUNDED_COUNT = (1 << 64) - 1


class TrajectoryFormatError(ValueError):
    """The stream header, fixed record, or delta chain is malformed."""


@dataclass(frozen=True)
class TrajectoryHeader:
    version: int
    rounds: int
    granularity: int
    encoding: int
    checkpoint_count: int
    record_bytes: int
    flags: int
    seed: int
    first_index: int
    sample_count: int
    rng_id: int

    @property
    def granularity_name(self) -> str:
        return {1: "quarter", 2: "double"}[self.granularity]

    @property
    def encoding_name(self) -> str:
        return {0: "state", 1: "delta"}[self.encoding]

    @property
    def unbounded(self) -> bool:
        return self.sample_count == UNBOUNDED_COUNT


def _read_exact(stream: BinaryIO, size: int, *, allow_clean_eof: bool) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            if allow_clean_eof and remaining == size:
                return b""
            raise TrajectoryFormatError("trajectory stream ended inside a fixed unit")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_header(stream: BinaryIO) -> TrajectoryHeader:
    raw = _read_exact(stream, HEADER_BYTES, allow_clean_eof=False)
    (
        magic,
        version,
        header_bytes,
        rounds,
        granularity,
        encoding,
        checkpoints,
        record_bytes,
        flags,
        reserved0,
        seed,
        first_index,
        sample_count,
        rng_id,
        reserved1,
    ) = HEADER_STRUCT.unpack(raw)
    expected_checkpoints = {1: 80, 2: 10}.get(granularity)
    expected_record_bytes = (
        184 + 64 * expected_checkpoints if expected_checkpoints is not None else None
    )
    if (
        magic != MAGIC
        or version != 1
        or header_bytes != HEADER_BYTES
        or rounds != 20
        or encoding not in (0, 1)
        or checkpoints != expected_checkpoints
        or record_bytes != expected_record_bytes
        or flags != 0x1F
        or reserved0 != 0
        or rng_id != 1
        or reserved1 != 0
    ):
        raise TrajectoryFormatError("trajectory header differs from format v1")
    if (
        sample_count != UNBOUNDED_COUNT
        and sample_count
        and first_index > UNBOUNDED_COUNT - (sample_count - 1)
    ):
        raise TrajectoryFormatError("finite sample index range wraps uint64")
    return TrajectoryHeader(
        version=version,
        rounds=rounds,
        granularity=granularity,
        encoding=encoding,
        checkpoint_count=checkpoints,
        record_bytes=record_bytes,
        flags=flags,
        seed=seed,
        first_index=first_index,
        sample_count=sample_count,
        rng_id=rng_id,
    )


def record_dtype(header: TrajectoryHeader) -> np.dtype:
    dtype = np.dtype(
        [
            ("sample_index", "<u8"),
            ("key", "u1", (32,)),
            ("nonce", "u1", (12,)),
            ("counter", "<u4"),
            ("initial", "<u4", (16,)),
            ("checkpoints", "<u4", (header.checkpoint_count, 16)),
            ("feedforward", "<u4", (16,)),
        ],
        align=False,
    )
    if dtype.itemsize != header.record_bytes:
        raise TrajectoryFormatError("NumPy record dtype size differs from header")
    return dtype


def iter_numpy_batches(
    stream: BinaryIO,
    header: TrajectoryHeader,
    *,
    batch_records: int = 256,
) -> Iterator[np.ndarray]:
    """Yield zero-copy structured arrays backed by one immutable bytes object."""

    if isinstance(batch_records, bool) or not isinstance(batch_records, int):
        raise TrajectoryFormatError("batch_records must be an integer")
    if batch_records < 1:
        raise TrajectoryFormatError("batch_records must be positive")
    dtype = record_dtype(header)
    remaining = None if header.unbounded else header.sample_count
    next_index = header.first_index
    while remaining is None or remaining:
        rows = batch_records if remaining is None else min(batch_records, remaining)
        payload = _read_exact(
            stream,
            rows * header.record_bytes,
            allow_clean_eof=remaining is None,
        )
        if not payload:
            return
        batch = np.frombuffer(payload, dtype=dtype, count=rows)
        indices = batch["sample_index"]
        if int(indices[0]) != next_index:
            raise TrajectoryFormatError("sample index differs from ordered stream")
        if not np.array_equal(
            indices,
            np.arange(next_index, next_index + rows, dtype=np.uint64),
        ):
            raise TrajectoryFormatError("sample indices are not contiguous")
        yield batch
        next_index += rows
        if remaining is not None:
            remaining -= rows


def reconstruct_states(
    batch: np.ndarray, header: TrajectoryHeader
) -> np.ndarray:
    """Return `[batch, initial+checkpoints, 16]` uint32 absolute states."""

    expected = record_dtype(header)
    if batch.dtype != expected or batch.ndim != 1:
        raise TrajectoryFormatError("batch dtype differs from stream header")
    states = np.empty(
        (len(batch), header.checkpoint_count + 1, 16), dtype=np.uint32
    )
    states[:, 0, :] = batch["initial"]
    checkpoints = batch["checkpoints"]
    if header.encoding == 0:
        states[:, 1:, :] = checkpoints
    else:
        for checkpoint in range(header.checkpoint_count):
            states[:, checkpoint + 1, :] = np.bitwise_xor(
                states[:, checkpoint, :], checkpoints[:, checkpoint, :]
            )
    return states


def learner_arrays(
    batch: np.ndarray, header: TrajectoryHeader
) -> dict[str, np.ndarray]:
    """Expose stable array names for a CPU/GPU prefetch worker."""

    return {
        "sample_index": batch["sample_index"],
        "key": batch["key"],
        "nonce": batch["nonce"],
        "counter": batch["counter"],
        "states": reconstruct_states(batch, header),
        "feedforward": batch["feedforward"],
    }


__all__ = [
    "HEADER_BYTES",
    "MAGIC",
    "TrajectoryFormatError",
    "TrajectoryHeader",
    "iter_numpy_batches",
    "learner_arrays",
    "read_header",
    "record_dtype",
    "reconstruct_states",
]
