"""Durable per-stream O1 memory for typed ChaCha round events.

The conveyor is deliberately a thin state/event bridge.  It does not execute
ChaCha, train a reader, retain an unbounded transcript, or solve for a key.  It
turns canonical round/word/bit coordinates into fixed float32 tensors, carries
one :class:`O1FastState` for each logical stream, and publishes restart state in
an integrity-checked atomic checkpoint.

Every update is bound to a stream-local ordinal and digest chain.  A stream ID
therefore cannot be silently recycled, and a reordered or repeated record is
rejected before any fast state is changed.  Recall uses an all-false O1 update
mask and verifies the carried bytes, making reads observably non-mutating.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import stat
import struct
import tempfile
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Final

import numpy as np

from .chacha_trace import (
    CHACHA20_ROUNDS,
    UINT32_MASK,
    WORDS_PER_STATE,
    ChaChaBlockTrace,
)
from .o1_streaming_core import (
    O1FastState,
    O1StreamingCoreConfig,
    StreamingO1KeyReader,
    require_torch,
    torch,
)


CONVEYOR_SCHEMA: Final = "o1-chacha-round-conveyor-v1"
CONVEYOR_VERSION: Final = 1
ENCODING_SCHEMA: Final = "o1-chacha-round-float32-event-address-v1"
CHECKPOINT_SCHEMA: Final = "o1-chacha-round-conveyor-checkpoint-v1"
CHECKPOINT_VERSION: Final = 1
CHECKPOINT_MAGIC: Final = b"O1CRC01\x00"
CHECKPOINT_DIGEST_BYTES: Final = hashlib.sha256().digest_size
EVENT_PAYLOAD_DIMENSION: Final = 8
EVENT_DIMENSION: Final = 32
ADDRESS_DIMENSION: Final = 32
BITS_PER_STATE: Final = WORDS_PER_STATE * 32
MAX_STREAM_ID_BYTES: Final = 1024
MAX_ORDINAL: Final = (1 << 64) - 1
MAX_CAUSAL_INDEX_GENERATION: Final = (1 << 64) - 1
MAX_CHECKPOINT_HEADER_BYTES: Final = 64 * 1024 * 1024
MAX_CHECKPOINT_BYTES: Final = 1 << 30
MAX_CHECKPOINT_STREAMS: Final = 1_000_000
_SHA256_HEX_LENGTH: Final = 2 * CHECKPOINT_DIGEST_BYTES


class ChaChaRoundConveyorError(ValueError):
    """A conveyor record, cursor, encoding, or checkpoint is invalid."""


class ChaChaEventKind(str, Enum):
    """Closed event vocabulary used by the float32 schema."""

    ROUND_STATE = "round-state"
    ROUND_CARRY = "round-carry"
    FEEDFORWARD_CARRY = "feedforward-carry"
    OUTPUT_WORD = "output-word"
    CAUSAL_RECEIPT = "causal-receipt"
    EXACT_SEARCH_RECEIPT = "exact-search-receipt"
    CONTROL = "control"


EVENT_KINDS: Final = tuple(ChaChaEventKind)
_EVENT_KIND_INDEX: Final = {kind: index for index, kind in enumerate(EVENT_KINDS)}

EVENT_CHANNELS: Final = (
    *(f"payload_{index}" for index in range(EVENT_PAYLOAD_DIMENSION)),
    *(f"payload_present_{index}" for index in range(EVENT_PAYLOAD_DIMENSION)),
    *(f"event_kind_{kind.value}" for kind in EVENT_KINDS),
    "word_scope",
    "bit_scope",
    "update_mode",
    "query_mode",
    "ordinal_hash_0",
    "ordinal_hash_1",
    "ordinal_hash_2",
    "ordinal_hash_3",
    "constant",
)
ADDRESS_CHANNELS: Final = (
    *(f"stream_hash_{index}" for index in range(8)),
    *(f"key_hash_{index}" for index in range(8)),
    "block_normalized",
    "round_normalized",
    "coordinate_normalized",
    "word_scope",
    "bit_scope",
    *(f"event_kind_{kind.value}" for kind in EVENT_KINDS),
    "coordinate_sin_1",
    "coordinate_cos_1",
    "coordinate_sin_2",
    "coordinate_cos_2",
)

if len(EVENT_CHANNELS) != EVENT_DIMENSION:  # pragma: no cover - import invariant.
    raise AssertionError("event schema width differs")
if len(ADDRESS_CHANNELS) != ADDRESS_DIMENSION:  # pragma: no cover
    raise AssertionError("address schema width differs")


def _canonical_json_bytes(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise ChaChaRoundConveyorError(f"value is not canonical JSON: {exc}") from exc


_ENCODING_DESCRIPTION: Final = {
    "schema": ENCODING_SCHEMA,
    "version": CONVEYOR_VERSION,
    "dtype": "float32",
    "byte_order_at_rest": "little-endian",
    "event_channels": EVENT_CHANNELS,
    "address_channels": ADDRESS_CHANNELS,
    "event_kinds": tuple(kind.value for kind in EVENT_KINDS),
    "coordinate_scope": {
        "word": [0, WORDS_PER_STATE - 1],
        "bit": [0, BITS_PER_STATE - 1],
    },
    "block": [0, UINT32_MASK],
    "round": [0, CHACHA20_ROUNDS],
}
ENCODING_SCHEMA_SHA256: Final = hashlib.sha256(
    _canonical_json_bytes(_ENCODING_DESCRIPTION)
).hexdigest()

_CONVEYOR_SCHEMA_DESCRIPTION: Final = {
    "schema": CONVEYOR_SCHEMA,
    "version": CONVEYOR_VERSION,
    "encoding_schema_sha256": ENCODING_SCHEMA_SHA256,
    "fast_state_schema": "O1FastState.to_bytes-v1",
    "ordinal": "per-stream-contiguous-uint64",
    "record_chain": "sha256-v1",
    "one_fast_state_per_stream": True,
}
CONVEYOR_SCHEMA_SHA256: Final = hashlib.sha256(
    _canonical_json_bytes(_CONVEYOR_SCHEMA_DESCRIPTION)
).hexdigest()

_CHECKPOINT_SCHEMA_DESCRIPTION: Final = {
    "schema": CHECKPOINT_SCHEMA,
    "version": CHECKPOINT_VERSION,
    "magic_hex": CHECKPOINT_MAGIC.hex(),
    "header": "canonical-json",
    "payload": "concatenated-O1FastState.to_bytes-in-sorted-stream-order",
    "trailer": "sha256(magic || header_length || header || payload)",
    "publication": "same-directory-temp-fsync-replace-directory-fsync",
}
CHECKPOINT_SCHEMA_SHA256: Final = hashlib.sha256(
    _canonical_json_bytes(_CHECKPOINT_SCHEMA_DESCRIPTION)
).hexdigest()


def _stream_id_bytes(value: object) -> bytes:
    if not isinstance(value, str) or not value:
        raise ChaChaRoundConveyorError("stream_id must be a non-empty string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ChaChaRoundConveyorError("stream_id must be valid UTF-8") from exc
    if len(encoded) > MAX_STREAM_ID_BYTES or "\x00" in value:
        raise ChaChaRoundConveyorError(
            f"stream_id must be at most {MAX_STREAM_ID_BYTES} UTF-8 bytes without NUL"
        )
    return encoded


def _nonnegative_int(value: object, field: str, maximum: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 <= value <= maximum
    ):
        raise ChaChaRoundConveyorError(f"{field} must be an integer in [0,{maximum}]")
    return value


def _sha256_hex(value: object, field: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != _SHA256_HEX_LENGTH
        or value != value.lower()
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ChaChaRoundConveyorError(f"{field} must be lowercase SHA-256 hex")
    return value


def _hash_float32(digest: bytes, count: int) -> np.ndarray:
    """Map independent digest words to stable finite float32 values in (-1,1)."""

    if len(digest) < count * 4:
        raise AssertionError("digest is too short for hash encoding")
    result = np.empty(count, dtype=np.float32)
    for index in range(count):
        word = int.from_bytes(digest[4 * index : 4 * index + 4], "big")
        mantissa = word >> 8
        result[index] = np.float32(2.0 * (mantissa + 0.5) / (1 << 24) - 1.0)
    return result


def _kind(value: object) -> ChaChaEventKind:
    if isinstance(value, ChaChaEventKind):
        return value
    if isinstance(value, str):
        try:
            return ChaChaEventKind(value)
        except ValueError as exc:
            raise ChaChaRoundConveyorError(
                "event_kind is outside the fixed schema"
            ) from exc
    raise ChaChaRoundConveyorError("event_kind is outside the fixed schema")


@dataclass(frozen=True)
class ChaChaRoundAddress:
    """A typed content address for one word or one bit of one block round."""

    stream_id: str
    block_index: int
    round_index: int
    event_kind: ChaChaEventKind
    word_index: int | None = None
    bit_index: int | None = None

    def __post_init__(self) -> None:
        _stream_id_bytes(self.stream_id)
        _nonnegative_int(self.block_index, "block_index", UINT32_MASK)
        _nonnegative_int(self.round_index, "round_index", CHACHA20_ROUNDS)
        object.__setattr__(self, "event_kind", _kind(self.event_kind))
        if (self.word_index is None) == (self.bit_index is None):
            raise ChaChaRoundConveyorError(
                "exactly one of word_index or bit_index is required"
            )
        if self.word_index is not None:
            _nonnegative_int(self.word_index, "word_index", WORDS_PER_STATE - 1)
        if self.bit_index is not None:
            _nonnegative_int(self.bit_index, "bit_index", BITS_PER_STATE - 1)

    @property
    def is_word(self) -> bool:
        return self.word_index is not None

    @property
    def coordinate(self) -> int:
        value = self.word_index if self.word_index is not None else self.bit_index
        if value is None:  # pragma: no cover - guarded by construction.
            raise AssertionError("address has no coordinate")
        return value

    @classmethod
    def word(
        cls,
        *,
        stream_id: str,
        block_index: int,
        round_index: int,
        word_index: int,
        event_kind: ChaChaEventKind = ChaChaEventKind.ROUND_STATE,
    ) -> ChaChaRoundAddress:
        return cls(
            stream_id=stream_id,
            block_index=block_index,
            round_index=round_index,
            event_kind=event_kind,
            word_index=word_index,
        )

    @classmethod
    def bit(
        cls,
        *,
        stream_id: str,
        block_index: int,
        round_index: int,
        bit_index: int,
        event_kind: ChaChaEventKind = ChaChaEventKind.CAUSAL_RECEIPT,
    ) -> ChaChaRoundAddress:
        return cls(
            stream_id=stream_id,
            block_index=block_index,
            round_index=round_index,
            event_kind=event_kind,
            bit_index=bit_index,
        )


def _payload(value: object) -> tuple[float, ...]:
    if isinstance(value, np.ndarray):
        if value.ndim != 1:
            raise ChaChaRoundConveyorError("payload must be a one-dimensional sequence")
        items: Sequence[object] = value.tolist()
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        items = value
    else:
        raise ChaChaRoundConveyorError("payload must be a finite numeric sequence")
    if len(items) > EVENT_PAYLOAD_DIMENSION:
        raise ChaChaRoundConveyorError(
            f"payload may contain at most {EVENT_PAYLOAD_DIMENSION} values"
        )
    parsed: list[float] = []
    for item in items:
        if isinstance(item, (bool, np.bool_)):
            raise ChaChaRoundConveyorError("payload values must not be boolean")
        try:
            untyped: Any = item
            numeric = float(untyped)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ChaChaRoundConveyorError(
                "payload must be a finite numeric sequence"
            ) from exc
        if not math.isfinite(numeric):
            raise ChaChaRoundConveyorError("payload values must be finite float32")
        with np.errstate(over="ignore", invalid="ignore"):
            scalar = np.float32(numeric)
        if not bool(np.isfinite(scalar)):
            raise ChaChaRoundConveyorError("payload values must be finite float32")
        parsed.append(float(scalar))
    return tuple(parsed)


@dataclass(frozen=True)
class ChaChaRoundEvent:
    """One ordered update record with at most eight float32 payload features."""

    address: ChaChaRoundAddress
    ordinal: int
    payload: tuple[float, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.address, ChaChaRoundAddress):
            raise TypeError("address must be ChaChaRoundAddress")
        _nonnegative_int(self.ordinal, "ordinal", MAX_ORDINAL)
        object.__setattr__(self, "payload", _payload(self.payload))

    @classmethod
    def word(
        cls,
        *,
        stream_id: str,
        block_index: int,
        round_index: int,
        word_index: int,
        ordinal: int,
        value: int,
        event_kind: ChaChaEventKind = ChaChaEventKind.ROUND_STATE,
    ) -> ChaChaRoundEvent:
        return cls(
            address=ChaChaRoundAddress.word(
                stream_id=stream_id,
                block_index=block_index,
                round_index=round_index,
                word_index=word_index,
                event_kind=event_kind,
            ),
            ordinal=ordinal,
            payload=chacha_u32_payload(value),
        )

    @classmethod
    def bit(
        cls,
        *,
        stream_id: str,
        block_index: int,
        round_index: int,
        bit_index: int,
        ordinal: int,
        payload: Sequence[float],
        event_kind: ChaChaEventKind = ChaChaEventKind.CAUSAL_RECEIPT,
    ) -> ChaChaRoundEvent:
        return cls(
            address=ChaChaRoundAddress.bit(
                stream_id=stream_id,
                block_index=block_index,
                round_index=round_index,
                bit_index=bit_index,
                event_kind=event_kind,
            ),
            ordinal=ordinal,
            payload=tuple(payload),
        )


def chacha_u32_payload(value: int) -> tuple[float, ...]:
    """Return a stable eight-channel view of a canonical ChaCha uint32 word."""

    word = _nonnegative_int(value, "value", UINT32_MASK)
    signed = word if word < (1 << 31) else word - (1 << 32)
    octets = word.to_bytes(4, "little")
    return tuple(
        float(np.float32(item))
        for item in (
            2.0 * (word + 0.5) / (1 << 32) - 1.0,
            signed / float(1 << 31),
            word.bit_count() / 16.0 - 1.0,
            *(2.0 * (octet + 0.5) / 256.0 - 1.0 for octet in octets),
            1.0 if word & (1 << 31) else -1.0,
        )
    )


def events_from_block_trace(
    trace: ChaChaBlockTrace,
    *,
    stream_id: str,
    block_index: int,
    start_ordinal: int = 0,
    include_carries: bool = True,
    include_output: bool = True,
) -> tuple[ChaChaRoundEvent, ...]:
    """Adapt canonical :mod:`chacha_trace` rows without recomputing ChaCha.

    The initial state is emitted first.  Each subsequent round emits its carry
    masks (when requested) followed by the sixteen resulting state words.
    Feed-forward carries and output words follow round twenty.
    """

    if not isinstance(trace, ChaChaBlockTrace):
        raise TypeError("trace must be ChaChaBlockTrace")
    trace.validate()
    _stream_id_bytes(stream_id)
    _nonnegative_int(block_index, "block_index", UINT32_MASK)
    _nonnegative_int(start_ordinal, "start_ordinal", MAX_ORDINAL)
    if not isinstance(include_carries, bool) or not isinstance(include_output, bool):
        raise ChaChaRoundConveyorError("trace inclusion flags must be boolean")
    count = WORDS_PER_STATE * (CHACHA20_ROUNDS + 1)
    if include_carries:
        count += WORDS_PER_STATE * (CHACHA20_ROUNDS + 1)
    if include_output:
        count += WORDS_PER_STATE
    # MAX_ORDINAL is a terminal cursor value; no record may consume it because
    # the next cursor would no longer fit in the checkpoint's uint64 schema.
    if start_ordinal > MAX_ORDINAL - count:
        raise ChaChaRoundConveyorError("trace event ordinals overflow uint64")

    result: list[ChaChaRoundEvent] = []
    ordinal = start_ordinal

    def append_words(
        words: Sequence[int], round_index: int, kind: ChaChaEventKind
    ) -> None:
        nonlocal ordinal
        for word_index, word in enumerate(words):
            result.append(
                ChaChaRoundEvent.word(
                    stream_id=stream_id,
                    block_index=block_index,
                    round_index=round_index,
                    word_index=word_index,
                    ordinal=ordinal,
                    value=word,
                    event_kind=kind,
                )
            )
            ordinal += 1

    append_words(trace.round_states[0], 0, ChaChaEventKind.ROUND_STATE)
    for round_index in range(1, CHACHA20_ROUNDS + 1):
        if include_carries:
            append_words(
                trace.round_carry_masks[round_index - 1],
                round_index,
                ChaChaEventKind.ROUND_CARRY,
            )
        append_words(
            trace.round_states[round_index],
            round_index,
            ChaChaEventKind.ROUND_STATE,
        )
    if include_carries:
        append_words(
            trace.feedforward_carry_masks,
            CHACHA20_ROUNDS,
            ChaChaEventKind.FEEDFORWARD_CARRY,
        )
    if include_output:
        append_words(
            trace.output_words,
            CHACHA20_ROUNDS,
            ChaChaEventKind.OUTPUT_WORD,
        )
    return tuple(result)


def _address_key_bytes(address: ChaChaRoundAddress) -> bytes:
    stream = _stream_id_bytes(address.stream_id)
    return (
        struct.pack(">H", len(stream))
        + stream
        + struct.pack(
            ">IBBBH",
            address.block_index,
            address.round_index,
            _EVENT_KIND_INDEX[address.event_kind],
            0 if address.is_word else 1,
            address.coordinate,
        )
    )


def encode_chacha_address(address: ChaChaRoundAddress) -> np.ndarray:
    """Encode one exact stream/block/round/coordinate/kind key as float32."""

    if not isinstance(address, ChaChaRoundAddress):
        raise TypeError("address must be ChaChaRoundAddress")
    result = np.zeros(ADDRESS_DIMENSION, dtype=np.float32)
    stream = _stream_id_bytes(address.stream_id)
    result[:8] = _hash_float32(hashlib.sha256(stream).digest(), 8)
    result[8:16] = _hash_float32(
        hashlib.sha256(_address_key_bytes(address)).digest(), 8
    )
    result[16] = np.float32(2.0 * (address.block_index + 0.5) / (UINT32_MASK + 1) - 1.0)
    result[17] = np.float32(
        2.0 * (address.round_index + 0.5) / (CHACHA20_ROUNDS + 1) - 1.0
    )
    coordinate_count = WORDS_PER_STATE if address.is_word else BITS_PER_STATE
    result[18] = np.float32(2.0 * (address.coordinate + 0.5) / coordinate_count - 1.0)
    result[19 if address.is_word else 20] = np.float32(1.0)
    result[21 + _EVENT_KIND_INDEX[address.event_kind]] = np.float32(1.0)
    angle = 2.0 * math.pi * (address.coordinate + 0.5) / coordinate_count
    result[28:] = np.asarray(
        (math.sin(angle), math.cos(angle), math.sin(2 * angle), math.cos(2 * angle)),
        dtype=np.float32,
    )
    if not np.all(np.isfinite(result)):  # pragma: no cover - construction invariant.
        raise AssertionError("address encoding is not finite")
    return result


def encode_chacha_event(
    value: ChaChaRoundEvent | ChaChaRoundAddress,
    *,
    query: bool = False,
) -> np.ndarray:
    """Encode an update record or an address-only non-mutating query."""

    if not isinstance(query, bool):
        raise TypeError("query must be boolean")
    if isinstance(value, ChaChaRoundEvent):
        if query:
            raise ChaChaRoundConveyorError("query encoding requires an address")
        address = value.address
        payload = value.payload
        ordinal = value.ordinal
    elif isinstance(value, ChaChaRoundAddress):
        if not query:
            raise ChaChaRoundConveyorError("update encoding requires an event")
        address = value
        payload = ()
        ordinal = None
    else:
        raise TypeError("value must be ChaChaRoundEvent or ChaChaRoundAddress")

    result = np.zeros(EVENT_DIMENSION, dtype=np.float32)
    if payload:
        result[: len(payload)] = np.asarray(payload, dtype=np.float32)
        result[8 : 8 + len(payload)] = np.float32(1.0)
    result[16 + _EVENT_KIND_INDEX[address.event_kind]] = np.float32(1.0)
    result[23 if address.is_word else 24] = np.float32(1.0)
    result[26 if query else 25] = np.float32(1.0)
    if ordinal is not None:
        result[27:31] = _hash_float32(
            hashlib.sha256(struct.pack(">Q", ordinal)).digest(), 4
        )
    result[31] = np.float32(1.0)
    if not np.all(np.isfinite(result)):  # pragma: no cover
        raise AssertionError("event encoding is not finite")
    return result


@dataclass(frozen=True)
class ChaChaRoundConveyorConfig:
    """Fixed encoder plus the small O1 reader architecture used by a conveyor."""

    model_dimension: int = 32
    heads: int = 4
    head_dimension: int = 8
    holographic_slots: int = 4
    feedforward_dimension: int = 64
    phase_scale: float = math.pi
    seed: int = 170017

    def __post_init__(self) -> None:
        # The core config owns the complete range and cross-field validation.
        self.o1_config

    @property
    def o1_config(self) -> O1StreamingCoreConfig:
        return O1StreamingCoreConfig(
            event_dimension=EVENT_DIMENSION,
            address_dimension=ADDRESS_DIMENSION,
            model_dimension=self.model_dimension,
            heads=self.heads,
            head_dimension=self.head_dimension,
            holographic_slots=self.holographic_slots,
            feedforward_dimension=self.feedforward_dimension,
            phase_scale=self.phase_scale,
            seed=self.seed,
        )

    def describe(self) -> dict[str, object]:
        return {
            "schema": CONVEYOR_SCHEMA,
            "version": CONVEYOR_VERSION,
            "conveyor_schema_sha256": CONVEYOR_SCHEMA_SHA256,
            "encoding_schema": ENCODING_SCHEMA,
            "encoding_schema_sha256": ENCODING_SCHEMA_SHA256,
            "event_channels": list(EVENT_CHANNELS),
            "address_channels": list(ADDRESS_CHANNELS),
            "o1": self.o1_config.describe(),
            "one_fast_state_per_stream": True,
            "stream_length_dependent_state": False,
        }

    @property
    def sha256(self) -> str:
        return hashlib.sha256(_canonical_json_bytes(self.describe())).hexdigest()


@dataclass(frozen=True)
class ChaChaStreamCursor:
    """Public immutable view of a stream's next accepted record."""

    stream_id: str
    next_ordinal: int
    previous_record_digest: str
    genesis_digest: str
    fast_state_sha256: str


@dataclass
class _StreamState:
    fast_state: O1FastState
    next_ordinal: int
    previous_record_digest: str


def _reader_state_bytes(reader: Any, config_sha256: str) -> bytes:
    """Canonical float32 slow-state serialization, including names and shapes."""

    if torch is None:  # pragma: no cover - require_torch gives the public error.
        require_torch()
    payload = bytearray(
        _canonical_json_bytes(
            {
                "schema": "o1-chacha-round-reader-slow-state-v1",
                "configuration_sha256": config_sha256,
            }
        )
    )
    payload.extend(b"\x00")
    state = reader.state_dict()
    for name in sorted(state):
        tensor = state[name].detach().to(device="cpu").contiguous()
        if tensor.dtype != torch.float32:
            raise ChaChaRoundConveyorError(f"reader parameter {name!r} must be float32")
        if not bool(torch.isfinite(tensor).all()):
            raise ChaChaRoundConveyorError(f"reader parameter {name!r} is not finite")
        name_bytes = name.encode("utf-8")
        if len(name_bytes) > 0xFFFF or tensor.ndim > 0xFF:
            raise ChaChaRoundConveyorError("reader parameter metadata is too large")
        payload.extend(struct.pack(">H", len(name_bytes)))
        payload.extend(name_bytes)
        payload.extend(struct.pack(">B", tensor.ndim))
        for dimension in tensor.shape:
            payload.extend(struct.pack(">I", int(dimension)))
        raw = tensor.numpy().astype("<f4", copy=False).tobytes(order="C")
        payload.extend(struct.pack(">Q", len(raw)))
        payload.extend(raw)
    return bytes(payload)


def _strict_json_object(value: bytes) -> dict[str, object]:
    def pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ChaChaRoundConveyorError(
                    f"checkpoint header repeats field {key!r}"
                )
            result[key] = item
        return result

    def reject_constant(constant: str) -> None:
        raise ChaChaRoundConveyorError(
            f"checkpoint header contains non-finite constant {constant}"
        )

    try:
        parsed = json.loads(
            value.decode("ascii"),
            object_pairs_hook=pairs_hook,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ChaChaRoundConveyorError("checkpoint header is invalid") from exc
    if not isinstance(parsed, dict):
        raise ChaChaRoundConveyorError("checkpoint header must be an object")
    if _canonical_json_bytes(parsed) != value:
        raise ChaChaRoundConveyorError("checkpoint header is not canonical")
    return parsed


def _read_regular_file(path: Path) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ChaChaRoundConveyorError(
            f"checkpoint cannot be opened as a regular file: {path}"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ChaChaRoundConveyorError("checkpoint is not a regular file")
        if metadata.st_size > MAX_CHECKPOINT_BYTES:
            raise ChaChaRoundConveyorError("checkpoint is too large")
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1 << 20))
            if not chunk:
                raise ChaChaRoundConveyorError("checkpoint was truncated while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _copy_regular_file(source: Path, destination: str) -> None:
    """Create and fsync a private rollback snapshot when links are unavailable."""

    read_flags = (
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    )
    write_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    source_descriptor = os.open(source, read_flags)
    destination_descriptor = -1
    complete = False
    try:
        if not stat.S_ISREG(os.fstat(source_descriptor).st_mode):
            raise ChaChaRoundConveyorError(
                "checkpoint destination changed while snapshotting"
            )
        destination_descriptor = os.open(destination, write_flags, 0o600)
        while chunk := os.read(source_descriptor, 1 << 20):
            offset = 0
            while offset < len(chunk):
                written = os.write(destination_descriptor, chunk[offset:])
                if written <= 0:  # pragma: no cover - regular files must progress.
                    raise OSError("rollback snapshot write made no progress")
                offset += written
        os.fsync(destination_descriptor)
        complete = True
    finally:
        os.close(source_descriptor)
        if destination_descriptor >= 0:
            os.close(destination_descriptor)
        if not complete:
            try:
                os.unlink(destination)
            except FileNotFoundError:
                pass


def _atomic_publish(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    directory_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    )
    directory = os.open(path.parent, directory_flags)
    try:
        descriptor, temporary = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
        )
    except Exception:
        os.close(directory)
        raise
    previous = f"{temporary}.previous"
    previous_linked = False
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            existing = os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(existing.st_mode) or stat.S_ISLNK(existing.st_mode):
                raise ChaChaRoundConveyorError(
                    "checkpoint destination must be a regular file"
                )
            # Keep the old inode reachable until the new directory entry is
            # durable.  This gives a post-replace fsync failure an atomic
            # rollback source without copying a potentially large checkpoint.
            try:
                os.link(path, previous, follow_symlinks=False)
            except OSError:
                # Some network/removable filesystems support atomic rename and
                # directory fsync but forbid hard links.  Preserve rollback
                # semantics there with a one-time copied snapshot.
                _copy_regular_file(path, previous)
            previous_linked = True
        os.replace(temporary, path)
        try:
            os.fsync(directory)
        except OSError as publication_error:
            try:
                if previous_linked:
                    os.replace(previous, path)
                    previous_linked = False
                else:
                    os.unlink(path)
                # The original error already makes durability uncertain.  The
                # second fsync is best-effort, but restore the live namespace
                # before reporting failure to the caller.
                try:
                    os.fsync(directory)
                except OSError:
                    pass
            except OSError as rollback_error:
                raise ChaChaRoundConveyorError(
                    "checkpoint publication failed and rollback was unsuccessful"
                ) from rollback_error
            raise publication_error
        if previous_linked:
            os.unlink(previous)
            previous_linked = False
            # The new checkpoint was committed by the preceding fsync; this
            # second call only makes removal of the private backup durable.
            try:
                os.fsync(directory)
            except OSError:
                pass
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        if previous_linked:
            try:
                os.unlink(previous)
            except FileNotFoundError:
                pass
        os.close(directory)


class ChaChaRoundConveyor:
    """Perpetual typed ChaCha event memory with bounded state per stream."""

    def __init__(
        self,
        config: ChaChaRoundConveyorConfig | None = None,
        *,
        causal_index_generation: int = 0,
        reader: StreamingO1KeyReader | None = None,
    ) -> None:
        require_torch()
        self.config = config or ChaChaRoundConveyorConfig()
        if not isinstance(self.config, ChaChaRoundConveyorConfig):
            raise TypeError("config must be ChaChaRoundConveyorConfig")
        self.causal_index_generation = _nonnegative_int(
            causal_index_generation,
            "causal_index_generation",
            MAX_CAUSAL_INDEX_GENERATION,
        )
        candidate = reader or StreamingO1KeyReader(self.config.o1_config)
        if not isinstance(candidate, StreamingO1KeyReader):
            raise TypeError("reader must be StreamingO1KeyReader")
        # ``o1_streaming_core`` provides a no-Torch fallback class under the
        # same public name.  Runtime validation above selects the real module;
        # Any avoids falsely narrowing to the fallback in static analysis.
        self.reader: Any = candidate
        if self.reader.config != self.config.o1_config:
            raise ChaChaRoundConveyorError("reader configuration differs")
        if torch is None:  # pragma: no cover
            raise AssertionError("require_torch returned without torch")
        for parameter in self.reader.parameters():
            if parameter.device.type != "cpu" or parameter.dtype != torch.float32:
                raise ChaChaRoundConveyorError(
                    "the ChaCha round conveyor requires a CPU float32 reader"
                )
        self.reader.eval()
        self._slow_state_sha256 = self._current_slow_state_sha256()
        self._streams: dict[str, _StreamState] = {}
        self._lock = threading.RLock()

    @property
    def slow_state_sha256(self) -> str:
        return self._slow_state_sha256

    @property
    def stream_count(self) -> int:
        with self._lock:
            return len(self._streams)

    @property
    def stream_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._streams))

    def _current_slow_state_sha256(self) -> str:
        return hashlib.sha256(
            _reader_state_bytes(self.reader, self.config.sha256)
        ).hexdigest()

    def _assert_slow_state(self) -> None:
        if self._current_slow_state_sha256() != self._slow_state_sha256:
            raise ChaChaRoundConveyorError(
                "reader slow state changed after conveyor construction"
            )

    def _initial_state(self) -> O1FastState:
        state = self.reader.core.initial_state(1, device="cpu")
        return state.detached()

    def _genesis_digest(self, stream_id: str) -> str:
        stream = _stream_id_bytes(stream_id)
        digest = hashlib.sha256()
        digest.update(b"o1-chacha-round-stream-genesis-v1\x00")
        digest.update(bytes.fromhex(self.config.sha256))
        digest.update(bytes.fromhex(self._slow_state_sha256))
        digest.update(struct.pack(">Q", self.causal_index_generation))
        digest.update(struct.pack(">H", len(stream)))
        digest.update(stream)
        return digest.hexdigest()

    def _record_digest(self, previous: str, event: ChaChaRoundEvent) -> str:
        _sha256_hex(previous, "previous_record_digest")
        digest = hashlib.sha256()
        digest.update(b"o1-chacha-round-record-v1\x00")
        digest.update(bytes.fromhex(previous))
        digest.update(bytes.fromhex(self.config.sha256))
        digest.update(struct.pack(">Q", self.causal_index_generation))
        key = _address_key_bytes(event.address)
        digest.update(struct.pack(">H", len(key)))
        digest.update(key)
        digest.update(struct.pack(">Q", event.ordinal))
        digest.update(struct.pack(">B", len(event.payload)))
        digest.update(np.asarray(event.payload, dtype="<f4").tobytes(order="C"))
        return digest.hexdigest()

    def stream_cursor(self, stream_id: str) -> ChaChaStreamCursor:
        """Return the active cursor, or a non-registering genesis cursor."""

        _stream_id_bytes(stream_id)
        with self._lock:
            self._assert_slow_state()
            state = self._streams.get(stream_id)
            if state is None:
                initial = self._initial_state()
                previous = self._genesis_digest(stream_id)
                return ChaChaStreamCursor(
                    stream_id=stream_id,
                    next_ordinal=0,
                    previous_record_digest=previous,
                    genesis_digest=previous,
                    fast_state_sha256=initial.sha256(self.config.o1_config),
                )
            return ChaChaStreamCursor(
                stream_id=stream_id,
                next_ordinal=state.next_ordinal,
                previous_record_digest=state.previous_record_digest,
                genesis_digest=self._genesis_digest(stream_id),
                fast_state_sha256=state.fast_state.sha256(self.config.o1_config),
            )

    def stream_cursors(self) -> tuple[ChaChaStreamCursor, ...]:
        with self._lock:
            self._assert_slow_state()
            return tuple(
                ChaChaStreamCursor(
                    stream_id=stream_id,
                    next_ordinal=self._streams[stream_id].next_ordinal,
                    previous_record_digest=self._streams[
                        stream_id
                    ].previous_record_digest,
                    genesis_digest=self._genesis_digest(stream_id),
                    fast_state_sha256=self._streams[stream_id].fast_state.sha256(
                        self.config.o1_config
                    ),
                )
                for stream_id in sorted(self._streams)
            )

    def fast_state_bytes(self, stream_id: str) -> bytes:
        """Return a copy of one registered stream's canonical fast-state bytes."""

        _stream_id_bytes(stream_id)
        with self._lock:
            self._assert_slow_state()
            state = self._streams.get(stream_id)
            if state is None:
                raise ChaChaRoundConveyorError("stream is not registered")
            return state.fast_state.to_bytes(self.config.o1_config)

    def preview_record_digest(self, event: ChaChaRoundEvent) -> str:
        """Return the next record digest after validating its live ordinal."""

        if not isinstance(event, ChaChaRoundEvent):
            raise TypeError("event must be ChaChaRoundEvent")
        with self._lock:
            self._assert_slow_state()
            state = self._streams.get(event.address.stream_id)
            expected = 0 if state is None else state.next_ordinal
            previous = (
                self._genesis_digest(event.address.stream_id)
                if state is None
                else state.previous_record_digest
            )
            if event.ordinal != expected:
                raise ChaChaRoundConveyorError(
                    f"stream {event.address.stream_id!r} expected ordinal "
                    f"{expected}, received {event.ordinal}"
                )
            return self._record_digest(previous, event)

    def _run_one(
        self,
        event: np.ndarray,
        address: np.ndarray,
        *,
        update: bool,
        state: O1FastState,
    ) -> tuple[np.float32, O1FastState]:
        if torch is None:  # pragma: no cover
            raise AssertionError("require_torch returned without torch")
        event_tensor = torch.from_numpy(
            np.ascontiguousarray(event.reshape(1, 1, EVENT_DIMENSION))
        )
        address_tensor = torch.from_numpy(
            np.ascontiguousarray(address.reshape(1, 1, ADDRESS_DIMENSION))
        )
        mask = torch.full((1, 1), update, dtype=torch.bool)
        logits, carried = self.reader(event_tensor, address_tensor, mask, state)
        scalar = np.float32(float(logits[0, 0].detach().cpu()))
        return scalar, carried.detached()

    def ingest(self, events: Sequence[ChaChaRoundEvent]) -> np.ndarray:
        """Atomically advance all addressed streams with ordered update records.

        Records are evaluated one at a time to make every possible external
        chunking bit-identical.  The newly computed states and cursors become
        visible together only after the complete batch succeeds.
        """

        if isinstance(events, (str, bytes, bytearray)) or not isinstance(
            events, Sequence
        ):
            raise TypeError("events must be a sequence of ChaChaRoundEvent")
        records = tuple(events)
        if any(not isinstance(event, ChaChaRoundEvent) for event in records):
            raise TypeError("events must contain only ChaChaRoundEvent")
        if not records:
            return np.empty(0, dtype=np.float32)

        with self._lock:
            self._assert_slow_state()
            cursors: dict[str, tuple[int, str]] = {}
            for event in records:
                stream_id = event.address.stream_id
                if stream_id not in cursors:
                    current = self._streams.get(stream_id)
                    cursors[stream_id] = (
                        (0, self._genesis_digest(stream_id))
                        if current is None
                        else (current.next_ordinal, current.previous_record_digest)
                    )
                expected, previous = cursors[stream_id]
                if event.ordinal != expected:
                    raise ChaChaRoundConveyorError(
                        f"stream {stream_id!r} expected ordinal {expected}, "
                        f"received {event.ordinal}"
                    )
                if expected == MAX_ORDINAL:
                    raise ChaChaRoundConveyorError(
                        f"stream {stream_id!r} exhausted its ordinal space"
                    )
                cursors[stream_id] = (
                    expected + 1,
                    self._record_digest(previous, event),
                )

            local_states: dict[str, O1FastState] = {}
            for stream_id in cursors:
                current = self._streams.get(stream_id)
                local_states[stream_id] = (
                    self._initial_state()
                    if current is None
                    else current.fast_state.clone().detached()
                )

            outputs = np.empty(len(records), dtype=np.float32)
            self.reader.eval()
            if torch is None:  # pragma: no cover
                raise AssertionError("require_torch returned without torch")
            with torch.no_grad():
                for index, event in enumerate(records):
                    stream_id = event.address.stream_id
                    outputs[index], local_states[stream_id] = self._run_one(
                        encode_chacha_event(event),
                        encode_chacha_address(event.address),
                        update=True,
                        state=local_states[stream_id],
                    )

            for stream_id, (next_ordinal, previous) in cursors.items():
                state = local_states[stream_id]
                state.validate(self.config.o1_config)
                self._streams[stream_id] = _StreamState(
                    fast_state=state,
                    next_ordinal=next_ordinal,
                    previous_record_digest=previous,
                )
            return outputs

    def recall(self, addresses: Sequence[ChaChaRoundAddress]) -> np.ndarray:
        """Read addressed logits without registering or changing any stream."""

        if isinstance(addresses, (str, bytes, bytearray)) or not isinstance(
            addresses, Sequence
        ):
            raise TypeError("addresses must be a sequence of ChaChaRoundAddress")
        queries = tuple(addresses)
        if any(not isinstance(address, ChaChaRoundAddress) for address in queries):
            raise TypeError("addresses must contain only ChaChaRoundAddress")
        if not queries:
            return np.empty(0, dtype=np.float32)

        with self._lock:
            self._assert_slow_state()
            registered_before = tuple(sorted(self._streams))
            before = {
                stream_id: (
                    state.next_ordinal,
                    state.previous_record_digest,
                    state.fast_state.to_bytes(self.config.o1_config),
                )
                for stream_id, state in self._streams.items()
            }
            transient: dict[str, O1FastState] = {}
            outputs = np.empty(len(queries), dtype=np.float32)
            self.reader.eval()
            if torch is None:  # pragma: no cover
                raise AssertionError("require_torch returned without torch")
            with torch.no_grad():
                for index, address in enumerate(queries):
                    registered = self._streams.get(address.stream_id)
                    if registered is not None:
                        state = registered.fast_state
                    else:
                        state = transient.get(address.stream_id)
                        if state is None:
                            state = self._initial_state()
                            transient[address.stream_id] = state
                    state_bytes = state.to_bytes(self.config.o1_config)
                    outputs[index], held = self._run_one(
                        encode_chacha_event(address, query=True),
                        encode_chacha_address(address),
                        update=False,
                        state=state,
                    )
                    if held.to_bytes(self.config.o1_config) != state_bytes:
                        raise AssertionError("recall mutated carried O1 state")

            if tuple(sorted(self._streams)) != registered_before:
                raise AssertionError("recall registered a stream")
            for stream_id, expected in before.items():
                actual = self._streams[stream_id]
                if (
                    actual.next_ordinal,
                    actual.previous_record_digest,
                    actual.fast_state.to_bytes(self.config.o1_config),
                ) != expected:
                    raise AssertionError("recall mutated a stream ledger")
            return outputs

    def _checkpoint_bytes_locked(self) -> bytes:
        self._assert_slow_state()
        rows: list[dict[str, object]] = []
        payload = bytearray()
        expected_state_bytes = self.config.o1_config.fast_state_bytes(1)
        for stream_id in sorted(self._streams):
            stream = self._streams[stream_id]
            fast_state = stream.fast_state.to_bytes(self.config.o1_config)
            if len(fast_state) != expected_state_bytes:  # pragma: no cover
                raise AssertionError("fast-state width differs")
            offset = len(payload)
            payload.extend(fast_state)
            rows.append(
                {
                    "stream_id": stream_id,
                    "stream_id_sha256": hashlib.sha256(
                        _stream_id_bytes(stream_id)
                    ).hexdigest(),
                    "next_ordinal": stream.next_ordinal,
                    "previous_record_digest": stream.previous_record_digest,
                    "genesis_digest": self._genesis_digest(stream_id),
                    "fast_state_offset": offset,
                    "fast_state_bytes": len(fast_state),
                    "fast_state_sha256": hashlib.sha256(fast_state).hexdigest(),
                }
            )
        header = _canonical_json_bytes(
            {
                "checkpoint_schema": CHECKPOINT_SCHEMA,
                "checkpoint_version": CHECKPOINT_VERSION,
                "checkpoint_schema_sha256": CHECKPOINT_SCHEMA_SHA256,
                "conveyor_schema": CONVEYOR_SCHEMA,
                "conveyor_schema_sha256": CONVEYOR_SCHEMA_SHA256,
                "encoding_schema": ENCODING_SCHEMA,
                "encoding_schema_sha256": ENCODING_SCHEMA_SHA256,
                "configuration_sha256": self.config.sha256,
                "slow_state_sha256": self._slow_state_sha256,
                "causal_index_generation": self.causal_index_generation,
                "stream_count": len(rows),
                "fast_state_bytes": len(payload),
                "streams": rows,
            }
        )
        if len(header) > MAX_CHECKPOINT_HEADER_BYTES:
            raise ChaChaRoundConveyorError("checkpoint header is too large")
        prefix = CHECKPOINT_MAGIC + struct.pack(">Q", len(header)) + header + payload
        result = prefix + hashlib.sha256(prefix).digest()
        if len(result) > MAX_CHECKPOINT_BYTES:
            raise ChaChaRoundConveyorError("checkpoint is too large")
        return result

    def checkpoint_bytes(self) -> bytes:
        """Return the canonical integrity envelope without writing it."""

        with self._lock:
            return self._checkpoint_bytes_locked()

    def save_checkpoint(self, path: str | os.PathLike[str]) -> str:
        """Publish one envelope by temp+fsync+replace+directory-fsync."""

        destination = Path(path)
        with self._lock:
            payload = self._checkpoint_bytes_locked()
            _atomic_publish(destination, payload)
        return hashlib.sha256(payload).hexdigest()

    def _parse_checkpoint(self, value: bytes) -> dict[str, _StreamState]:
        minimum = len(CHECKPOINT_MAGIC) + 8 + 2 + CHECKPOINT_DIGEST_BYTES
        if not isinstance(value, bytes) or len(value) < minimum:
            raise ChaChaRoundConveyorError("checkpoint is truncated")
        if len(value) > MAX_CHECKPOINT_BYTES:
            raise ChaChaRoundConveyorError("checkpoint is too large")
        if value[: len(CHECKPOINT_MAGIC)] != CHECKPOINT_MAGIC:
            raise ChaChaRoundConveyorError("checkpoint magic/schema differs")
        header_length = struct.unpack(
            ">Q", value[len(CHECKPOINT_MAGIC) : len(CHECKPOINT_MAGIC) + 8]
        )[0]
        if not 2 <= header_length <= MAX_CHECKPOINT_HEADER_BYTES:
            raise ChaChaRoundConveyorError("checkpoint header length differs")
        header_start = len(CHECKPOINT_MAGIC) + 8
        header_end = header_start + header_length
        if header_end + CHECKPOINT_DIGEST_BYTES > len(value):
            raise ChaChaRoundConveyorError("checkpoint header is truncated")
        prefix = value[:-CHECKPOINT_DIGEST_BYTES]
        expected_digest = hashlib.sha256(prefix).digest()
        if not hmac.compare_digest(value[-CHECKPOINT_DIGEST_BYTES:], expected_digest):
            raise ChaChaRoundConveyorError("checkpoint envelope digest differs")
        header = _strict_json_object(value[header_start:header_end])
        expected_header_fields = {
            "checkpoint_schema",
            "checkpoint_version",
            "checkpoint_schema_sha256",
            "conveyor_schema",
            "conveyor_schema_sha256",
            "encoding_schema",
            "encoding_schema_sha256",
            "configuration_sha256",
            "slow_state_sha256",
            "causal_index_generation",
            "stream_count",
            "fast_state_bytes",
            "streams",
        }
        if set(header) != expected_header_fields:
            raise ChaChaRoundConveyorError("checkpoint header fields differ")
        checkpoint_version = _nonnegative_int(
            header["checkpoint_version"], "checkpoint_version", CHECKPOINT_VERSION
        )
        checkpoint_generation = _nonnegative_int(
            header["causal_index_generation"],
            "causal_index_generation",
            MAX_CAUSAL_INDEX_GENERATION,
        )
        if (
            header["checkpoint_schema"] != CHECKPOINT_SCHEMA
            or checkpoint_version != CHECKPOINT_VERSION
            or header["checkpoint_schema_sha256"] != CHECKPOINT_SCHEMA_SHA256
            or header["conveyor_schema"] != CONVEYOR_SCHEMA
            or header["conveyor_schema_sha256"] != CONVEYOR_SCHEMA_SHA256
            or header["encoding_schema"] != ENCODING_SCHEMA
            or header["encoding_schema_sha256"] != ENCODING_SCHEMA_SHA256
        ):
            raise ChaChaRoundConveyorError("checkpoint schema/version hash differs")
        if header["configuration_sha256"] != self.config.sha256:
            raise ChaChaRoundConveyorError("checkpoint configuration hash differs")
        if header["slow_state_sha256"] != self._slow_state_sha256:
            raise ChaChaRoundConveyorError("checkpoint slow-state hash differs")
        if checkpoint_generation != self.causal_index_generation:
            raise ChaChaRoundConveyorError("checkpoint causal-index generation differs")
        stream_count = _nonnegative_int(
            header["stream_count"], "stream_count", MAX_CHECKPOINT_STREAMS
        )
        fast_state_bytes = _nonnegative_int(
            header["fast_state_bytes"],
            "fast_state_bytes",
            MAX_CHECKPOINT_BYTES,
        )
        rows = header["streams"]
        if not isinstance(rows, list) or len(rows) != stream_count:
            raise ChaChaRoundConveyorError("checkpoint stream inventory differs")
        state_payload = value[header_end:-CHECKPOINT_DIGEST_BYTES]
        if len(state_payload) != fast_state_bytes:
            raise ChaChaRoundConveyorError("checkpoint fast-state byte count differs")
        expected_one_state = self.config.o1_config.fast_state_bytes(1)
        expected_row_fields = {
            "stream_id",
            "stream_id_sha256",
            "next_ordinal",
            "previous_record_digest",
            "genesis_digest",
            "fast_state_offset",
            "fast_state_bytes",
            "fast_state_sha256",
        }
        restored: dict[str, _StreamState] = {}
        cursor = 0
        previous_stream_id: str | None = None
        for row in rows:
            if not isinstance(row, dict) or set(row) != expected_row_fields:
                raise ChaChaRoundConveyorError("checkpoint stream fields differ")
            stream_id = row["stream_id"]
            stream_bytes = _stream_id_bytes(stream_id)
            if stream_id in restored or (
                previous_stream_id is not None and stream_id <= previous_stream_id
            ):
                raise ChaChaRoundConveyorError(
                    "checkpoint streams are duplicated or not sorted"
                )
            previous_stream_id = stream_id
            if row["stream_id_sha256"] != hashlib.sha256(stream_bytes).hexdigest():
                raise ChaChaRoundConveyorError("checkpoint stream ID digest differs")
            next_ordinal = _nonnegative_int(
                row["next_ordinal"], "next_ordinal", MAX_ORDINAL
            )
            if next_ordinal == 0:
                raise ChaChaRoundConveyorError(
                    "checkpoint cannot register an unused stream"
                )
            previous_digest = _sha256_hex(
                row["previous_record_digest"], "previous_record_digest"
            )
            if row["genesis_digest"] != self._genesis_digest(stream_id):
                raise ChaChaRoundConveyorError("checkpoint stream genesis differs")
            offset = _nonnegative_int(
                row["fast_state_offset"],
                "fast_state_offset",
                MAX_CHECKPOINT_BYTES,
            )
            byte_count = _nonnegative_int(
                row["fast_state_bytes"],
                "stream fast_state_bytes",
                MAX_CHECKPOINT_BYTES,
            )
            if offset != cursor or byte_count != expected_one_state:
                raise ChaChaRoundConveyorError("checkpoint fast-state layout differs")
            end = offset + byte_count
            payload = state_payload[offset:end]
            if len(payload) != byte_count:
                raise ChaChaRoundConveyorError("checkpoint fast state is truncated")
            if row["fast_state_sha256"] != hashlib.sha256(payload).hexdigest():
                raise ChaChaRoundConveyorError("checkpoint fast-state digest differs")
            try:
                state = O1FastState.from_bytes(
                    payload,
                    config=self.config.o1_config,
                    batch_size=1,
                    device="cpu",
                )
            except (TypeError, ValueError) as exc:
                raise ChaChaRoundConveyorError(
                    "checkpoint fast state is invalid"
                ) from exc
            if state.to_bytes(self.config.o1_config) != payload:
                raise ChaChaRoundConveyorError("checkpoint fast state is not canonical")
            restored[stream_id] = _StreamState(
                fast_state=state.detached(),
                next_ordinal=next_ordinal,
                previous_record_digest=previous_digest,
            )
            cursor = end
        if cursor != len(state_payload):
            raise ChaChaRoundConveyorError("checkpoint has trailing fast-state bytes")
        return restored

    def _same_streams(self, candidate: dict[str, _StreamState]) -> bool:
        if set(candidate) != set(self._streams):
            return False
        for stream_id, current in self._streams.items():
            other = candidate[stream_id]
            if (
                current.next_ordinal != other.next_ordinal
                or current.previous_record_digest != other.previous_record_digest
                or current.fast_state.to_bytes(self.config.o1_config)
                != other.fast_state.to_bytes(self.config.o1_config)
            ):
                return False
        return True

    def load_checkpoint(self, path: str | os.PathLike[str]) -> None:
        """Restore an envelope atomically, rejecting rollback into live streams."""

        source = Path(path)
        with self._lock:
            self._assert_slow_state()
            restored = self._parse_checkpoint(_read_regular_file(source))
            if self._streams and not self._same_streams(restored):
                raise ChaChaRoundConveyorError(
                    "checkpoint would reorder or replace live stream state"
                )
            self._streams = restored

    @classmethod
    def from_checkpoint(
        cls,
        path: str | os.PathLike[str],
        *,
        config: ChaChaRoundConveyorConfig | None = None,
        causal_index_generation: int = 0,
        reader: StreamingO1KeyReader | None = None,
    ) -> ChaChaRoundConveyor:
        result = cls(
            config,
            causal_index_generation=causal_index_generation,
            reader=reader,
        )
        result.load_checkpoint(path)
        return result

    # Short, discoverable lifecycle aliases for service loops.
    def checkpoint(self, path: str | os.PathLike[str]) -> str:
        return self.save_checkpoint(path)

    def restore(self, path: str | os.PathLike[str]) -> None:
        self.load_checkpoint(path)
