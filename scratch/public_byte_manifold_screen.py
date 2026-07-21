#!/usr/bin/env python3
"""BUILD-only public byte-manifold rank screen.

Every target-time input is public.  For each key-byte coordinate, all 256 byte
values are inserted into four SHAKE-derived public complement fills and passed
through exact RFC 8439 ChaCha20.  Residual-mask geometry and stdlib codec lengths
are frozen before BUILD truth bytes are materialized.  Truth is then used only
to select training prototypes and, after all score vectors freeze, to look up
the held-out byte rank.

This is a byte-local supplied-coordinate diagnostic.  It is not a Full-256
candidate-rank, entropy, domain-reduction, or recovery claim.  The program
writes nothing and emits one canonical JSON object on stdout.
"""

from __future__ import annotations

import bz2
import hashlib
import json
import lzma
import math
import os
import resource
import stat
import struct
import sys
import time
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import numpy as np

from o1_crypto_lab import chacha_trace, fresh_challenge
from o1_crypto_lab.full256_proof_pool import make_deterministic_known_target
from o1_crypto_lab.living_inverse import PublicTargetView, canonical_json_bytes
from o1_crypto_lab.o1c114_parent_criticality_local_reader import (
    BUILD_FIELD_SEALS,
    BUILD_INDICES,
    BUILD_SEED,
    BUILD_SPLIT,
    BuildFieldSeal,
)
from o1_crypto_lab import o1c117_chronological_rup_run as frozen_run


ATTEMPT_ID = "SCRATCH-PUBLIC-BYTE-MANIFOLD-A"
SCHEMA = "o1-256-public-byte-manifold-screen-v1"
DOMAIN = b"SCRATCH-PUBLIC-BYTE-MANIFOLD-A-V1"
FILL_DOMAIN = DOMAIN + b"\0FILL\0"
ORDER_DOMAIN = DOMAIN + b"\0ORDER\0"
TARGET_COUNT = 4
BYTE_COORDINATES = 32
BYTE_VALUES = 256
FILL_COUNT = 4
GEOMETRY_FEATURES = 6
CODEC_FEATURES = 3
FEATURES_PER_FILL = GEOMETRY_FEATURES + CODEC_FEATURES
FEATURE_DIMENSION = FILL_COUNT * FEATURES_PER_FILL
CANDIDATE_BLOCKS_PER_TARGET = BYTE_COORDINATES * BYTE_VALUES * FILL_COUNT
CANDIDATE_BLOCKS = TARGET_COUNT * CANDIDATE_BLOCKS_PER_TARGET
CPU_BUDGET_SECONDS = 360.0
MEMORY_BUDGET_BYTES = 192 * 1024 * 1024
PRIMARY_ARM = "primary"
ARM_NAMES = (
    PRIMARY_ARM,
    "raw_hamming",
    "coordinate_rotation",
    "target_derangement",
    "public_order",
)
SCORE_ARM_NAMES = ARM_NAMES[:-1]
MATCHED_CONTROLS = (
    "raw_hamming",
    "coordinate_rotation",
    "target_derangement",
)
CONTRACT_BEGIN = b"<!-- BYTE-MANIFOLD-CONTRACT-BEGIN -->\n"
CONTRACT_END = b"<!-- BYTE-MANIFOLD-CONTRACT-END -->"
FOLD_PIPE_MAGIC = b"O1PBM-FOLD-V1\0"
FOLD_PIPE_ERROR = b"O1PBM-ERROR\0"

if (
    BUILD_INDICES != (0, 1, 2, 3)
    or len(BUILD_FIELD_SEALS) != TARGET_COUNT
    or FEATURE_DIMENSION != 36
    or CANDIDATE_BLOCKS != 131_072
):  # pragma: no cover - fixed experiment specification
    raise RuntimeError("public byte-manifold scratch specification differs")


class PublicByteManifoldError(RuntimeError):
    """A public boundary, feature freeze, score freeze, rank, or budget differs."""


@dataclass(frozen=True)
class ExactMatch:
    """One attacker-generated candidate that exactly matches the public block."""

    coordinate: int
    value: int
    fill_index: int
    key: bytes


@dataclass(frozen=True)
class LabelFreeTarget:
    """One target containing only public-derived, immutable arrays."""

    seal: BuildFieldSeal
    public: PublicTargetView
    primary_features: np.ndarray
    deranged_features: np.ndarray
    raw_hamming: np.ndarray
    order_hashes: tuple[tuple[bytes, ...], ...]
    feature_sha256: Mapping[str, str]
    fill_sha256: str
    order_sha256: str
    candidate_output_sha256: str
    exact_matches: tuple[ExactMatch, ...]


@dataclass(frozen=True)
class FrozenFoldScores:
    """All numeric score vectors for one outer fold, frozen before held truth."""

    held_index: int
    training_indices: tuple[int, ...]
    scores: Mapping[str, np.ndarray]
    score_sha256: Mapping[str, str]


def _canonical_bytes(value: object) -> bytes:
    try:
        rendered = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise PublicByteManifoldError("value is not canonical finite ASCII JSON") from exc
    return rendered.encode("ascii")


def _sha256(value: bytes) -> str:
    if not isinstance(value, bytes):
        raise PublicByteManifoldError("SHA-256 input must be bytes")
    return hashlib.sha256(value).hexdigest()


def _root() -> Path:
    return Path(__file__).resolve().parents[1]


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as exc:
        raise PublicByteManifoldError(f"{label} is unreadable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise PublicByteManifoldError(f"{label} is not a regular file")
    return payload


def _contract_bytes(path: Path) -> bytes:
    payload = _read_regular(path, "frozen contract document")
    if payload.count(CONTRACT_BEGIN) != 1 or payload.count(CONTRACT_END) != 1:
        raise PublicByteManifoldError("frozen contract markers differ")
    begin = payload.index(CONTRACT_BEGIN) + len(CONTRACT_BEGIN)
    end = payload.index(CONTRACT_END, begin)
    contract = payload[begin:end]
    if (
        not contract.startswith(b"### Frozen byte-manifold contract\n")
        or b"SCRATCH-PUBLIC-BYTE-MANIFOLD-A" not in contract
        or not contract.endswith(b"search under equal work.\n")
    ):
        raise PublicByteManifoldError("frozen contract payload differs")
    return contract


def _peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _enforce_budget(cpu_started: float) -> None:
    if time.process_time() - cpu_started > CPU_BUDGET_SECONDS:
        raise PublicByteManifoldError("fixed CPU budget exceeded")
    if _peak_rss_bytes() > MEMORY_BUDGET_BYTES:
        raise PublicByteManifoldError("fixed memory budget exceeded")


def _public_target(seal: BuildFieldSeal, root: Path) -> PublicTargetView:
    relative = frozen_run.SIDECAR_RELATIVE[seal.index]
    expected_sha256 = frozen_run.SIDECAR_SHA256[seal.index]
    path = (root / relative).resolve(strict=True)
    if not path.is_relative_to(root):
        raise PublicByteManifoldError("BUILD sidecar escapes lab root")
    if _sha256(_read_regular(path, "BUILD public sidecar")) != expected_sha256:
        raise PublicByteManifoldError("BUILD public sidecar seal differs")
    try:
        public = frozen_run._public_from_sidecar(  # noqa: SLF001
            path, seal
        )  # pyright: ignore[reportPrivateUsage]
    except Exception as exc:
        raise PublicByteManifoldError("BUILD public sidecar parse differs") from exc
    public.validate()
    if public.block_count != 1 or public.digest() != seal.public_view_sha256:
        raise PublicByteManifoldError("BUILD public view differs")
    return public


def _public_bytes(public: PublicTargetView) -> bytes:
    public.validate()
    payload = canonical_json_bytes(public.describe())
    if not payload or payload.endswith(b"\n"):
        raise PublicByteManifoldError("canonical public bytes differ")
    return payload


def _public_fills(public: PublicTargetView) -> tuple[tuple[bytes, ...], ...]:
    payload = _public_bytes(public)
    rows = tuple(
        tuple(
            hashlib.shake_256(
                FILL_DOMAIN + payload + struct.pack("<HH", coordinate, fill_index)
            ).digest(32)
            for fill_index in range(FILL_COUNT)
        )
        for coordinate in range(BYTE_COORDINATES)
    )
    flat = tuple(value for row in rows for value in row)
    if len(flat) != BYTE_COORDINATES * FILL_COUNT or len(set(flat)) != len(flat):
        raise PublicByteManifoldError("public complement fill panel differs")
    return rows


def _public_order_hashes(
    public: PublicTargetView,
) -> tuple[tuple[bytes, ...], ...]:
    payload = _public_bytes(public)
    rows = tuple(
        tuple(
            hashlib.shake_256(
                ORDER_DOMAIN + payload + struct.pack("<HH", coordinate, value)
            ).digest(32)
            for value in range(BYTE_VALUES)
        )
        for coordinate in range(BYTE_COORDINATES)
    )
    if any(len(set(row)) != BYTE_VALUES for row in rows):
        raise PublicByteManifoldError("public order hashes are not unique")
    return rows


def _digest_rows(rows: Sequence[Sequence[bytes]], label: str) -> str:
    digest = hashlib.sha256(DOMAIN + label.encode("ascii") + b"\0")
    count = 0
    for outer_index, row in enumerate(rows):
        for inner_index, value in enumerate(row):
            if not isinstance(value, bytes) or len(value) not in (32,):
                raise PublicByteManifoldError(f"{label} row differs")
            digest.update(struct.pack("<HH", outer_index, inner_index))
            digest.update(value)
            count += 1
    if count == 0:
        raise PublicByteManifoldError(f"{label} panel is empty")
    return digest.hexdigest()


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != 64 or len(right) != 64:
        raise PublicByteManifoldError("ChaCha residual width differs")
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


def _residual_features(residual: bytes) -> tuple[np.ndarray, int]:
    if not isinstance(residual, bytes) or len(residual) != 64:
        raise PublicByteManifoldError("residual must contain exactly 64 bytes")
    mask = np.unpackbits(
        np.frombuffer(residual, dtype=np.uint8), bitorder="little"
    ).astype(np.bool_, copy=False)
    if mask.shape != (512,):
        raise PublicByteManifoldError("residual mask shape differs")
    one_positions = np.flatnonzero(mask).astype(np.float64) + 1.0
    gaps = np.diff(one_positions)
    centered = mask.astype(np.float64) - float(np.mean(mask, dtype=np.float64))
    denominator = float(np.dot(centered, centered))
    lag1 = (
        float(np.dot(centered[:-1], centered[1:]) / denominator)
        if denominator > 0.0
        else 0.0
    )
    padded = np.pad(mask.astype(np.int8), (1, 0))
    runs = int(np.count_nonzero((padded[1:] == 1) & (padded[:-1] == 0)))
    row = np.asarray(
        (
            float(np.mean(one_positions, dtype=np.float64))
            if len(one_positions)
            else 0.0,
            float(np.std(one_positions, dtype=np.float64))
            if len(one_positions)
            else 0.0,
            float(np.mean(gaps, dtype=np.float64)) if len(gaps) else 0.0,
            float(np.std(gaps, dtype=np.float64)) if len(gaps) else 0.0,
            float(runs),
            lag1,
            float(len(zlib.compress(residual, level=9))),
            float(len(bz2.compress(residual, compresslevel=9))),
            float(len(lzma.compress(residual, preset=6))),
        ),
        dtype=np.float64,
    )
    popcount = sum(byte.bit_count() for byte in residual)
    if (
        row.shape != (FEATURES_PER_FILL,)
        or not np.all(np.isfinite(row))
        or not 0 <= popcount <= 512
    ):
        raise PublicByteManifoldError("residual feature row differs")
    return row, popcount


def _self_checks() -> str:
    zero, zero_count = _residual_features(bytes(64))
    ones, ones_count = _residual_features(bytes([0xFF]) * 64)
    alternating, alternating_count = _residual_features(bytes([0x55]) * 64)
    if (
        zero_count != 0
        or not np.array_equal(zero[:6], np.zeros(6, dtype=np.float64))
        or ones_count != 512
        or ones[0] != 256.5
        or ones[2] != 1.0
        or ones[3] != 0.0
        or ones[4] != 1.0
        or ones[5] != 0.0
        or alternating_count != 256
        or alternating[2] != 2.0
        or alternating[3] != 0.0
        or alternating[4] != 256.0
        or alternating[5] != -511.0 / 512.0
    ):
        raise PublicByteManifoldError("fixed residual feature self-check differs")
    held = np.arange(BYTE_VALUES * FEATURE_DIMENSION, dtype=np.float64).reshape(
        BYTE_VALUES, FEATURE_DIMENSION
    )
    prototypes = np.vstack((held[1], held[2], held[3]))
    vectorized = _all_prototype_scores(held, prototypes)
    explicit = np.asarray(
        [
            sum(
                (float(held[value, dimension]) - float(prototypes[row, dimension]))
                ** 2
                for row in range(3)
                for dimension in range(FEATURE_DIMENSION)
            )
            / (3.0 * FEATURE_DIMENSION)
            for value in range(BYTE_VALUES)
        ],
        dtype=np.float64,
    )
    if not np.allclose(vectorized, explicit, rtol=0.0, atol=1e-9):
        raise PublicByteManifoldError("all-prototype score self-check differs")
    order_hashes = tuple(
        hashlib.sha256(DOMAIN + struct.pack("<H", value)).digest()
        for value in range(BYTE_VALUES)
    )
    tied = np.zeros(BYTE_VALUES, dtype=np.float64)
    truth_value = 137
    expected_public_rank = sorted(
        range(BYTE_VALUES), key=lambda value: (order_hashes[value], value)
    ).index(truth_value) + 1
    if (
        _rank_score(tied, order_hashes, truth_value) != expected_public_rank
        or _rank_public(order_hashes, truth_value) != expected_public_rank
    ):
        raise PublicByteManifoldError("exact tie-rank self-check differs")
    score_shape = (BYTE_COORDINATES, BYTE_VALUES)
    synthetic_scores = {
        name: _freeze_f64(
            np.full(score_shape, float(index), dtype=np.float64),
            score_shape,
            f"synthetic {name} score",
        )
        for index, name in enumerate(SCORE_ARM_NAMES)
    }
    synthetic_fold = FrozenFoldScores(
        held_index=0,
        training_indices=(1, 2, 3),
        scores=synthetic_scores,
        score_sha256={
            name: _array_sha256(value, score_shape, f"synthetic {name} score")
            for name, value in synthetic_scores.items()
        },
    )
    round_trip = _deserialize_fold_scores(_serialize_fold_scores(synthetic_fold), 0)
    if any(
        not np.array_equal(round_trip.scores[name], synthetic_fold.scores[name])
        for name in SCORE_ARM_NAMES
    ):
        raise PublicByteManifoldError("fold score transport self-check differs")
    payload = zero.astype("<f8", copy=False).tobytes()
    payload += ones.astype("<f8", copy=False).tobytes()
    payload += alternating.astype("<f8", copy=False).tobytes()
    payload += vectorized.astype("<f8", copy=False).tobytes()
    payload += b"".join(order_hashes)
    payload += b"".join(
        round_trip.scores[name].astype("<f8", copy=False).tobytes(order="C")
        for name in SCORE_ARM_NAMES
    )
    return _sha256(payload)


def _freeze_f64(value: np.ndarray, shape: tuple[int, ...], label: str) -> np.ndarray:
    array = np.asarray(value, dtype=np.float64)
    if array.shape != shape or not np.all(np.isfinite(array)):
        raise PublicByteManifoldError(f"{label} array differs")
    frozen = np.frombuffer(
        array.astype("<f8", copy=False).tobytes(order="C"), dtype="<f8"
    ).reshape(shape)
    frozen.setflags(write=False)
    return frozen


def _array_sha256(value: np.ndarray, shape: tuple[int, ...], label: str) -> str:
    if value.shape != shape or value.flags.writeable or not np.all(np.isfinite(value)):
        raise PublicByteManifoldError(f"{label} frozen array differs")
    return _sha256(value.astype("<f8", copy=False).tobytes(order="C"))


def _target_features(
    seal: BuildFieldSeal,
    public: PublicTargetView,
    deranged_output: bytes,
    cpu_started: float,
) -> tuple[LabelFreeTarget, dict[str, object]]:
    fills = _public_fills(public)
    order_hashes = _public_order_hashes(public)
    primary = np.zeros(
        (BYTE_COORDINATES, BYTE_VALUES, FEATURE_DIMENSION), dtype=np.float64
    )
    deranged = np.zeros_like(primary)
    raw_hamming = np.zeros((BYTE_COORDINATES, BYTE_VALUES), dtype=np.float64)
    output_digest = hashlib.sha256(DOMAIN + b"\0CANDIDATE-OUTPUTS\0")
    primary_ones = 0
    deranged_ones = 0
    evaluated = 0
    reference_checks = 0
    exact_matches: list[ExactMatch] = []
    public_output = public.output_blocks[0]

    for coordinate in range(BYTE_COORDINATES):
        for value in range(BYTE_VALUES):
            primary_rows: list[np.ndarray] = []
            deranged_rows: list[np.ndarray] = []
            hamming_sum = 0
            for fill_index in range(FILL_COUNT):
                candidate = bytearray(fills[coordinate][fill_index])
                candidate[coordinate] = value
                candidate_key = bytes(candidate)
                output = fresh_challenge.chacha20_block(
                    candidate_key, public.counter_schedule[0], public.nonce
                )
                if coordinate == value == fill_index == 0:
                    reference = chacha_trace.chacha20_block(
                        candidate_key, public.counter_schedule[0], public.nonce
                    )
                    if output != reference:
                        raise PublicByteManifoldError("independent ChaCha oracle differs")
                    reference_checks += 1
                output_digest.update(struct.pack("<HBB", coordinate, value, fill_index))
                output_digest.update(output)
                residual = _xor_bytes(output, public_output)
                deranged_residual = _xor_bytes(output, deranged_output)
                primary_feature, popcount = _residual_features(residual)
                deranged_feature, deranged_popcount = _residual_features(
                    deranged_residual
                )
                primary_rows.append(primary_feature)
                deranged_rows.append(deranged_feature)
                hamming_sum += popcount
                primary_ones += popcount
                deranged_ones += deranged_popcount
                evaluated += 1
                if residual == bytes(64):
                    exact_matches.append(
                        ExactMatch(coordinate, value, fill_index, candidate_key)
                    )
            primary[coordinate, value] = np.concatenate(primary_rows)
            deranged[coordinate, value] = np.concatenate(deranged_rows)
            raw_hamming[coordinate, value] = hamming_sum / FILL_COUNT
        _enforce_budget(cpu_started)

    feature_shape = (BYTE_COORDINATES, BYTE_VALUES, FEATURE_DIMENSION)
    score_shape = (BYTE_COORDINATES, BYTE_VALUES)
    primary_frozen = _freeze_f64(primary, feature_shape, "primary feature")
    deranged_frozen = _freeze_f64(deranged, feature_shape, "deranged feature")
    hamming_frozen = _freeze_f64(raw_hamming, score_shape, "raw Hamming")
    hashes = {
        "primary": _array_sha256(primary_frozen, feature_shape, "primary feature"),
        "target_derangement": _array_sha256(
            deranged_frozen, feature_shape, "deranged feature"
        ),
        "raw_hamming": _array_sha256(hamming_frozen, score_shape, "raw Hamming"),
    }
    target = LabelFreeTarget(
        seal=seal,
        public=public,
        primary_features=primary_frozen,
        deranged_features=deranged_frozen,
        raw_hamming=hamming_frozen,
        order_hashes=order_hashes,
        feature_sha256=hashes,
        fill_sha256=_digest_rows(fills, "FILLS"),
        order_sha256=_digest_rows(order_hashes, "ORDER"),
        candidate_output_sha256=output_digest.hexdigest(),
        exact_matches=tuple(exact_matches),
    )
    record: dict[str, object] = {
        "target_index": seal.index,
        "target_id": seal.target_id,
        "public_sha256": public.digest(),
        "public_bytes_sha256": _sha256(_public_bytes(public)),
        "deranged_output_source_index": BUILD_INDICES[(seal.index + 1) % TARGET_COUNT],
        "fill_sha256": target.fill_sha256,
        "order_sha256": target.order_sha256,
        "feature_sha256": hashes,
        "candidate_output_sha256": target.candidate_output_sha256,
        "candidate_blocks": evaluated,
        "reference_oracle_checks": reference_checks,
        "primary_residual_one_count": primary_ones,
        "deranged_residual_one_count": deranged_ones,
        "public_exact_match_count": len(exact_matches),
        "public_exact_match_coordinates": [
            {
                "coordinate": row.coordinate,
                "value": row.value,
                "fill_index": row.fill_index,
                "candidate_key_hex": row.key.hex(),
            }
            for row in exact_matches
        ],
    }
    if evaluated != CANDIDATE_BLOCKS_PER_TARGET or reference_checks != 1:
        raise PublicByteManifoldError("target candidate block accounting differs")
    return target, record


def _freeze_targets(
    cpu_started: float,
) -> tuple[tuple[LabelFreeTarget, ...], list[dict[str, object]], str]:
    root = _root().resolve(strict=True)
    publics = tuple(_public_target(seal, root) for seal in BUILD_FIELD_SEALS)
    if tuple(public.digest() for public in publics) != tuple(
        seal.public_view_sha256 for seal in BUILD_FIELD_SEALS
    ):
        raise PublicByteManifoldError("BUILD public panel order differs")
    targets: list[LabelFreeTarget] = []
    records: list[dict[str, object]] = []
    freeze_rows: list[dict[str, object]] = []
    for position, (seal, public) in enumerate(
        zip(BUILD_FIELD_SEALS, publics, strict=True)
    ):
        deranged_output = publics[(position + 1) % TARGET_COUNT].output_blocks[0]
        target, record = _target_features(
            seal, public, deranged_output, cpu_started
        )
        targets.append(target)
        records.append(record)
        freeze_rows.append(
            {
                "target_index": seal.index,
                "public_sha256": public.digest(),
                "feature_sha256": dict(target.feature_sha256),
                "fill_sha256": target.fill_sha256,
                "order_sha256": target.order_sha256,
                "candidate_output_sha256": target.candidate_output_sha256,
            }
        )
    if tuple(target.seal.index for target in targets) != BUILD_INDICES:
        raise PublicByteManifoldError("frozen BUILD target order differs")
    contract_path = root / "research" / "NEXT_ACTIONS.md"
    freeze = {
        "schema": "o1-256-public-byte-manifold-feature-freeze-v1",
        "attempt_id": ATTEMPT_ID,
        "contract_sha256": _sha256(_contract_bytes(contract_path)),
        "target_rows": freeze_rows,
        "feature_order": [
            "one_position_mean",
            "one_position_population_sd",
            "one_gap_mean",
            "one_gap_population_sd",
            "one_run_count",
            "mask_lag1_autocorrelation",
            "zlib9_bytes",
            "bz2_9_bytes",
            "lzma6_bytes",
        ],
        "fill_order": list(range(FILL_COUNT)),
        "feature_dimension": FEATURE_DIMENSION,
        "labels_materialized": 0,
    }
    return tuple(targets), records, _sha256(_canonical_bytes(freeze))


def _truth_key_for_target(target: LabelFreeTarget) -> bytes:
    known = make_deterministic_known_target(
        seed=BUILD_SEED, split=BUILD_SPLIT, index=target.seal.index
    )
    if (
        known.target_id != target.seal.target_id
        or known.key_sha256 != target.seal.truth_key_sha256
        or known.public.digest() != target.public.digest()
        or known.public.digest() != target.seal.public_view_sha256
    ):
        raise PublicByteManifoldError("late BUILD truth seal differs")
    key = bytes(known._key)  # noqa: SLF001 - post-feature-freeze BUILD label
    if len(key) != BYTE_COORDINATES or _sha256(key) != target.seal.truth_key_sha256:
        raise PublicByteManifoldError("late BUILD truth bytes differ")
    return key


def _training_truth_keys(
    targets: Sequence[LabelFreeTarget], held_index: int
) -> dict[int, bytes]:
    if held_index not in BUILD_INDICES:
        raise PublicByteManifoldError("training truth held index differs")
    return {
        index: _truth_key_for_target(targets[index])
        for index in BUILD_INDICES
        if index != held_index
    }


def _late_truth_keys(targets: Sequence[LabelFreeTarget]) -> tuple[bytes, ...]:
    return tuple(_truth_key_for_target(targets[index]) for index in BUILD_INDICES)


def _training_stats(
    targets: Sequence[LabelFreeTarget],
    training_indices: Sequence[int],
    coordinate: int,
    arm: str,
) -> tuple[np.ndarray, np.ndarray]:
    if arm == PRIMARY_ARM:
        matrices = [targets[index].primary_features for index in training_indices]
    elif arm == "target_derangement":
        matrices = [targets[index].deranged_features for index in training_indices]
    else:
        raise PublicByteManifoldError("training scaler arm differs")
    corpus = np.concatenate(
        [matrix[coordinate] for matrix in matrices], axis=0
    ).astype(np.float64, copy=False)
    if corpus.shape != (3 * BYTE_VALUES, FEATURE_DIMENSION):
        raise PublicByteManifoldError("target-LOO scaling corpus differs")
    mean = np.asarray(np.mean(corpus, axis=0, dtype=np.float64), dtype=np.float64)
    standard_deviation = np.asarray(
        np.std(corpus, axis=0, dtype=np.float64), dtype=np.float64
    )
    if (
        mean.shape != (FEATURE_DIMENSION,)
        or standard_deviation.shape != (FEATURE_DIMENSION,)
        or not np.all(np.isfinite(mean))
        or not np.all(np.isfinite(standard_deviation))
    ):
        raise PublicByteManifoldError("target-LOO scaler differs")
    return mean, standard_deviation


def _normalize(
    value: np.ndarray, mean: np.ndarray, standard_deviation: np.ndarray
) -> np.ndarray:
    array = np.asarray(value, dtype=np.float64)
    if array.shape[-1] != FEATURE_DIMENSION:
        raise PublicByteManifoldError("normalization feature dimension differs")
    safe = np.where(standard_deviation > 0.0, standard_deviation, 1.0)
    normalized = (array - mean) / safe
    normalized[..., standard_deviation == 0.0] = 0.0
    if not np.all(np.isfinite(normalized)):
        raise PublicByteManifoldError("normalized feature is non-finite")
    return normalized


def _all_prototype_scores(held: np.ndarray, prototypes: np.ndarray) -> np.ndarray:
    if held.shape != (BYTE_VALUES, FEATURE_DIMENSION) or prototypes.shape != (
        3,
        FEATURE_DIMENSION,
    ):
        raise PublicByteManifoldError("prototype score input differs")
    differences = held[:, np.newaxis, :] - prototypes[np.newaxis, :, :]
    scores = np.asarray(
        np.mean(differences * differences, axis=(1, 2), dtype=np.float64),
        dtype=np.float64,
    )
    if scores.shape != (BYTE_VALUES,) or not np.all(np.isfinite(scores)):
        raise PublicByteManifoldError("prototype scores differ")
    return scores


def _score_fold(
    targets: Sequence[LabelFreeTarget],
    held_index: int,
    training_truth_keys: Mapping[int, bytes],
) -> FrozenFoldScores:
    training_indices = tuple(index for index in BUILD_INDICES if index != held_index)
    if (
        held_index not in BUILD_INDICES
        or tuple(sorted(training_truth_keys)) != training_indices
        or any(len(value) != BYTE_COORDINATES for value in training_truth_keys.values())
    ):
        raise PublicByteManifoldError("fold training-only truth boundary differs")
    shape = (BYTE_COORDINATES, BYTE_VALUES)
    scores = {
        name: np.zeros(shape, dtype=np.float64) for name in SCORE_ARM_NAMES
    }
    held_target = targets[held_index]

    for coordinate in range(BYTE_COORDINATES):
        primary_mean, primary_sd = _training_stats(
            targets, training_indices, coordinate, PRIMARY_ARM
        )
        held_primary = _normalize(
            held_target.primary_features[coordinate], primary_mean, primary_sd
        )
        primary_prototypes = np.vstack(
            [
                _normalize(
                    targets[index].primary_features[
                        coordinate, training_truth_keys[index][coordinate]
                    ],
                    primary_mean,
                    primary_sd,
                )
                for index in training_indices
            ]
        )
        scores[PRIMARY_ARM][coordinate] = _all_prototype_scores(
            held_primary, primary_prototypes
        )

        source_coordinate = (coordinate + 1) % BYTE_COORDINATES
        source_mean, source_sd = _training_stats(
            targets, training_indices, source_coordinate, PRIMARY_ARM
        )
        rotated_prototypes = np.vstack(
            [
                _normalize(
                    targets[index].primary_features[
                        source_coordinate,
                        training_truth_keys[index][source_coordinate],
                    ],
                    source_mean,
                    source_sd,
                )
                for index in training_indices
            ]
        )
        scores["coordinate_rotation"][coordinate] = _all_prototype_scores(
            held_primary, rotated_prototypes
        )

        deranged_mean, deranged_sd = _training_stats(
            targets, training_indices, coordinate, "target_derangement"
        )
        held_deranged = _normalize(
            held_target.deranged_features[coordinate], deranged_mean, deranged_sd
        )
        deranged_prototypes = np.vstack(
            [
                _normalize(
                    targets[index].deranged_features[
                        coordinate, training_truth_keys[index][coordinate]
                    ],
                    deranged_mean,
                    deranged_sd,
                )
                for index in training_indices
            ]
        )
        scores["target_derangement"][coordinate] = _all_prototype_scores(
            held_deranged, deranged_prototypes
        )
        scores["raw_hamming"][coordinate] = held_target.raw_hamming[coordinate]

    frozen = {
        name: _freeze_f64(value, shape, f"{name} fold score")
        for name, value in scores.items()
    }
    hashes = {
        name: _array_sha256(value, shape, f"{name} fold score")
        for name, value in frozen.items()
    }
    return FrozenFoldScores(
        held_index=held_index,
        training_indices=training_indices,
        scores=frozen,
        score_sha256=hashes,
    )


def _serialize_fold_scores(fold: FrozenFoldScores) -> bytes:
    payload = bytearray(FOLD_PIPE_MAGIC)
    payload.extend(struct.pack("<B", fold.held_index))
    shape = (BYTE_COORDINATES, BYTE_VALUES)
    for name in SCORE_ARM_NAMES:
        value = fold.scores[name]
        if value.shape != shape or value.flags.writeable or not np.all(np.isfinite(value)):
            raise PublicByteManifoldError("child fold score serialization differs")
        payload.extend(value.astype("<f8", copy=False).tobytes(order="C"))
    return bytes(payload)


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    written = 0
    while written < len(view):
        count = os.write(descriptor, view[written:])
        if count <= 0:
            raise PublicByteManifoldError("fold score pipe write differs")
        written += count


def _fold_score_child(
    targets: Sequence[LabelFreeTarget], held_index: int, descriptor: int
) -> None:
    try:
        training = _training_truth_keys(targets, held_index)
        fold = _score_fold(targets, held_index, training)
        payload = _serialize_fold_scores(fold)
        status = 0
    except BaseException as exc:  # pragma: no cover - fail-closed child transport
        message = f"{type(exc).__name__}: {exc}".encode("utf-8", errors="replace")
        payload = FOLD_PIPE_ERROR + message[:4096]
        status = 1
    try:
        _write_all(descriptor, payload)
    finally:
        os.close(descriptor)
    os._exit(status)


def _deserialize_fold_scores(payload: bytes, held_index: int) -> FrozenFoldScores:
    shape = (BYTE_COORDINATES, BYTE_VALUES)
    array_bytes = BYTE_COORDINATES * BYTE_VALUES * 8
    expected = len(FOLD_PIPE_MAGIC) + 1 + len(SCORE_ARM_NAMES) * array_bytes
    if (
        len(payload) != expected
        or not payload.startswith(FOLD_PIPE_MAGIC)
        or payload[len(FOLD_PIPE_MAGIC)] != held_index
    ):
        raise PublicByteManifoldError("isolated fold score payload differs")
    offset = len(FOLD_PIPE_MAGIC) + 1
    scores: dict[str, np.ndarray] = {}
    for name in SCORE_ARM_NAMES:
        block = payload[offset : offset + array_bytes]
        offset += array_bytes
        array = np.frombuffer(block, dtype="<f8").reshape(shape)
        scores[name] = _freeze_f64(array, shape, f"isolated {name} fold score")
    if offset != len(payload):
        raise PublicByteManifoldError("isolated fold score trailing bytes differ")
    hashes = {
        name: _array_sha256(value, shape, f"isolated {name} fold score")
        for name, value in scores.items()
    }
    return FrozenFoldScores(
        held_index=held_index,
        training_indices=tuple(
            index for index in BUILD_INDICES if index != held_index
        ),
        scores=scores,
        score_sha256=hashes,
    )


def _isolated_score_fold(
    targets: Sequence[LabelFreeTarget], held_index: int
) -> FrozenFoldScores:
    if not hasattr(os, "fork"):
        raise PublicByteManifoldError("physical held-label isolation requires fork")
    read_descriptor, write_descriptor = os.pipe()
    process_id = os.fork()
    if process_id == 0:  # pragma: no cover - exercised by the scientific runner
        os.close(read_descriptor)
        _fold_score_child(targets, held_index, write_descriptor)
        raise AssertionError("fold child returned")
    os.close(write_descriptor)
    chunks: list[bytes] = []
    try:
        while True:
            chunk = os.read(read_descriptor, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(read_descriptor)
    waited_id, wait_status = os.waitpid(process_id, 0)
    payload = b"".join(chunks)
    if waited_id != process_id:
        raise PublicByteManifoldError("fold child identity differs")
    if payload.startswith(FOLD_PIPE_ERROR):
        message = payload[len(FOLD_PIPE_ERROR) :].decode("utf-8", errors="replace")
        raise PublicByteManifoldError(f"isolated fold scorer failed: {message}")
    if not os.WIFEXITED(wait_status) or os.WEXITSTATUS(wait_status) != 0:
        raise PublicByteManifoldError("isolated fold scorer exited unsuccessfully")
    return _deserialize_fold_scores(payload, held_index)


def _score_freeze_sha256(
    folds: Sequence[FrozenFoldScores], feature_freeze_sha256: str
) -> str:
    document = {
        "schema": "o1-256-public-byte-manifold-score-freeze-v1",
        "attempt_id": ATTEMPT_ID,
        "feature_freeze_sha256": feature_freeze_sha256,
        "held_truth_rank_lookups": 0,
        "folds": [
            {
                "held_index": fold.held_index,
                "training_indices": list(fold.training_indices),
                "score_sha256": dict(fold.score_sha256),
            }
            for fold in folds
        ],
    }
    return _sha256(_canonical_bytes(document))


def _rank_score(
    scores: np.ndarray, order_hashes: Sequence[bytes], truth_value: int
) -> int:
    if (
        scores.shape != (BYTE_VALUES,)
        or not np.all(np.isfinite(scores))
        or len(order_hashes) != BYTE_VALUES
        or not 0 <= truth_value < BYTE_VALUES
    ):
        raise PublicByteManifoldError("score-rank input differs")
    order = sorted(
        range(BYTE_VALUES),
        key=lambda value: (float(scores[value]), order_hashes[value], value),
    )
    if sorted(order) != list(range(BYTE_VALUES)):
        raise PublicByteManifoldError("score order is not a permutation")
    return order.index(truth_value) + 1


def _rank_public(order_hashes: Sequence[bytes], truth_value: int) -> int:
    if len(order_hashes) != BYTE_VALUES or not 0 <= truth_value < BYTE_VALUES:
        raise PublicByteManifoldError("public-order rank input differs")
    order = sorted(range(BYTE_VALUES), key=lambda value: (order_hashes[value], value))
    return order.index(truth_value) + 1


def _rank_fold(
    target: LabelFreeTarget, fold: FrozenFoldScores, held_truth_key: bytes
) -> dict[str, object]:
    if target.seal.index != fold.held_index or len(held_truth_key) != BYTE_COORDINATES:
        raise PublicByteManifoldError("held rank lookup boundary differs")
    ranks: dict[str, list[int]] = {name: [] for name in ARM_NAMES}
    for coordinate in range(BYTE_COORDINATES):
        truth_value = held_truth_key[coordinate]
        order_hashes = target.order_hashes[coordinate]
        for name in SCORE_ARM_NAMES:
            ranks[name].append(
                _rank_score(fold.scores[name][coordinate], order_hashes, truth_value)
            )
        ranks["public_order"].append(_rank_public(order_hashes, truth_value))
    bits = {
        name: float(
            np.mean(
                [math.log2(BYTE_VALUES / rank) for rank in arm_ranks],
                dtype=np.float64,
            )
        )
        for name, arm_ranks in ranks.items()
    }
    public_gain = bits[PRIMARY_ARM] - bits["public_order"]
    margins = {
        name: bits[PRIMARY_ARM] - bits[name] for name in MATCHED_CONTROLS
    }
    return {
        "target_index": fold.held_index,
        "training_indices": list(fold.training_indices),
        "score_sha256": dict(fold.score_sha256),
        "ranks": ranks,
        "mean_log_rank_bits": bits,
        "public_order_gain_bits_per_byte": public_gain,
        "control_margins_bits_per_byte": margins,
    }


def _summaries(
    folds: Sequence[Mapping[str, object]],
) -> tuple[dict[str, dict[str, object]], dict[str, object], str]:
    arm_summaries: dict[str, dict[str, object]] = {}
    for arm in ARM_NAMES:
        all_ranks = [
            int(rank)
            for fold in folds
            for rank in cast(Mapping[str, list[int]], fold["ranks"])[arm]
        ]
        fold_bits = [
            float(cast(Mapping[str, float], fold["mean_log_rank_bits"])[arm])
            for fold in folds
        ]
        mean_bits = float(np.mean(fold_bits, dtype=np.float64))
        arm_summaries[arm] = {
            "fold_mean_log_rank_bits": fold_bits,
            "mean_log_rank_bits": mean_bits,
            "geometric_mean_true_byte_rank": BYTE_VALUES / (2.0**mean_bits),
            "arithmetic_mean_true_byte_rank": float(
                np.mean(all_ranks, dtype=np.float64)
            ),
            "median_true_byte_rank": float(np.median(all_ranks)),
            "rank1_count_of_128": sum(rank == 1 for rank in all_ranks),
            "questions": len(all_ranks),
        }
    gains = [
        float(cast(float, fold["public_order_gain_bits_per_byte"])) for fold in folds
    ]
    control_rows: dict[str, dict[str, object]] = {}
    for control in MATCHED_CONTROLS:
        margins = [
            float(
                cast(Mapping[str, float], fold["control_margins_bits_per_byte"])[
                    control
                ]
            )
            for fold in folds
        ]
        control_rows[control] = {
            "fold_margins_bits_per_byte": margins,
            "mean_margin_bits_per_byte": float(
                np.mean(margins, dtype=np.float64)
            ),
            "primary_better_folds": sum(value > 0.0 for value in margins),
        }
    mean_gain = float(np.mean(gains, dtype=np.float64))
    positive_gain_folds = sum(value > 0.0 for value in gains)
    strong = (
        mean_gain >= 0.25
        and positive_gain_folds == TARGET_COUNT
        and all(
            float(cast(float, row["mean_margin_bits_per_byte"])) >= 0.10
            and int(cast(int, row["primary_better_folds"])) >= 3
            for row in control_rows.values()
        )
    )
    breadcrumb = (
        mean_gain > 0.0
        and positive_gain_folds >= 3
        and all(
            float(cast(float, row["mean_margin_bits_per_byte"])) > 0.0
            for row in control_rows.values()
        )
    )
    if strong:
        classification = "STRONG_PUBLIC_BYTE_MANIFOLD_SIGNAL"
    elif breadcrumb:
        classification = "PUBLIC_BYTE_MANIFOLD_BREADCRUMB"
    else:
        classification = "NO_PUBLIC_BYTE_MANIFOLD_SIGNAL"
    gate: dict[str, object] = {
        "strong_passed": strong,
        "breadcrumb_passed": breadcrumb,
        "fold_public_order_gains_bits_per_byte": gains,
        "mean_public_order_gain_bits_per_byte": mean_gain,
        "positive_public_order_gain_folds": positive_gain_folds,
        "matched_control_margins": control_rows,
        "strong_minimum_mean_public_gain_bits_per_byte": 0.25,
        "strong_required_positive_public_gain_folds": 4,
        "strong_minimum_mean_margin_per_control_bits_per_byte": 0.10,
        "strong_minimum_better_folds_per_control": 3,
        "breadcrumb_minimum_positive_public_gain_folds": 3,
    }
    return arm_summaries, gate, classification


def run() -> dict[str, object]:
    wall_started = time.monotonic()
    cpu_started = time.process_time()
    child_usage_started = resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu_started = child_usage_started.ru_utime + child_usage_started.ru_stime
    recorded_at = datetime.now(UTC).isoformat()
    self_check_sha256 = _self_checks()
    targets, target_records, feature_freeze_sha256 = _freeze_targets(cpu_started)

    # Each child materializes only the other three BUILD keys, emits frozen
    # score vectors, and exits.  The label-free parent cannot access a held key
    # until every fold score has been received and hashed.
    score_folds = tuple(
        _isolated_score_fold(targets, held_index)
        for held_index in BUILD_INDICES
    )
    score_freeze_sha256 = _score_freeze_sha256(
        score_folds, feature_freeze_sha256
    )

    # This is the first parent-process path that materializes any BUILD truth.
    # Held truth enters only after every fold score array and hash is frozen.
    truth_keys = _late_truth_keys(targets)
    fold_records = [
        _rank_fold(targets[index], score_folds[index], truth_keys[index])
        for index in BUILD_INDICES
    ]
    arm_summaries, gate, classification = _summaries(fold_records)

    exact_matches = [
        (target.seal.index, match)
        for target in targets
        for match in target.exact_matches
    ]
    exact_truth_matches = sum(
        match.key == truth_keys[target_index]
        for target_index, match in exact_matches
    )
    _enforce_budget(cpu_started)
    parent_cpu_seconds = time.process_time() - cpu_started
    child_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    child_cpu_seconds = (
        child_usage.ru_utime + child_usage.ru_stime - child_cpu_started
    )
    cpu_seconds = parent_cpu_seconds + child_cpu_seconds
    wall_seconds = time.monotonic() - wall_started
    parent_peak_rss = _peak_rss_bytes()
    child_peak_raw = int(child_usage.ru_maxrss)
    child_peak_rss = (
        child_peak_raw if sys.platform == "darwin" else child_peak_raw * 1024
    )
    peak_rss = max(parent_peak_rss, child_peak_rss)
    source_path = Path(__file__).resolve(strict=True)
    root = _root().resolve(strict=True)
    fast_source = Path(fresh_challenge.__file__).resolve(strict=True)
    reference_source = Path(chacha_trace.__file__).resolve(strict=True)
    contract_path = (root / "research" / "NEXT_ACTIONS.md").resolve(strict=True)
    if any(
        not path.is_relative_to(root)
        for path in (source_path, fast_source, reference_source, contract_path)
    ):
        raise PublicByteManifoldError("source path escapes lab root")

    scientific: dict[str, object] = {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "scope": "BUILD_ONLY_STAGE_A_BYTE_LOCAL_DIAGNOSTIC",
        "hypothesis": (
            "public residual-mask geometry under target-LOO truth-byte prototypes "
            "compresses held-out true-byte rank beyond equal-work public controls"
        ),
        "mechanism": {
            "primitive": "RFC 8439 ChaCha20 block, 20 rounds",
            "unknown_target_key_bits": 256,
            "byte_coordinates": BYTE_COORDINATES,
            "byte_values": BYTE_VALUES,
            "public_complement_fills_per_coordinate": FILL_COUNT,
            "candidate_blocks": CANDIDATE_BLOCKS,
            "candidate_generation": (
                "SHAKE256(D||NUL||FILL||NUL||canonical_public||LE16(j)||LE16(r)); "
                "replace byte j by v"
            ),
            "feature_dimension": FEATURE_DIMENSION,
            "features_per_fill": FEATURES_PER_FILL,
            "feature_order": [
                "one_position_mean",
                "one_position_population_sd",
                "one_gap_mean",
                "one_gap_population_sd",
                "one_run_count",
                "mask_lag1_autocorrelation",
                "zlib9_bytes",
                "bz2_9_bytes",
                "lzma6_bytes",
            ],
            "fill_concatenation_order": [0, 1, 2, 3],
            "scaling": "per-arm per-fold per-coordinate population mean/SD",
            "prototype_score": "sum squared distance to all 3 prototypes / (3*36)",
            "score_direction": "lower_is_better",
            "rank_tie_break": "ORDER_SHAKE256_then_numeric_byte",
            "persistent_prototype_bytes_per_fold": (
                BYTE_COORDINATES * 3 * FEATURE_DIMENSION * 8
            ),
        },
        "controls": list(MATCHED_CONTROLS) + ["public_order"],
        "invariants": {
            "self_check_sha256": self_check_sha256,
            "feature_freeze_sha256": feature_freeze_sha256,
            "score_freeze_sha256": score_freeze_sha256,
            "independent_chacha_oracle_checks": TARGET_COUNT,
            "all_prototype_not_nearest_prototype": True,
            "exact_lexicographic_rank": True,
            "fixed_zero_codec_deltas_omitted_as_affine_duplicates": True,
        },
        "lifecycle": {
            "all_public_feature_control_arrays_and_hashes_before_labels": True,
            "all_fold_score_arrays_and_hashes_before_held_rank_lookup": True,
            "fold_scorer_receives_held_truth_bytes": False,
            "fold_scorers_are_physically_isolated_children": True,
            "parent_truth_materialized_after_all_score_children": True,
            "labels_materialized": TARGET_COUNT,
            "heldout_byte_rank_lookups": TARGET_COUNT * BYTE_COORDINATES,
            "development_label_reads": 0,
            "fresh_targets": 0,
            "page_burns": 0,
            "solver_proof_rup_or_no_good_inputs": 0,
            "target_trace_inputs": 0,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "network_access": False,
            "mps_or_gpu": False,
        },
        "targets": target_records,
        "folds": fold_records,
        "arms": arm_summaries,
        "classification": classification,
        "classification_gate": gate,
        "claim_boundary": {
            "byte_local_rank_questions": TARGET_COUNT * BYTE_COORDINATES,
            "public_exact_candidate_matches": len(exact_matches),
            "exact_truth_key_matches": exact_truth_matches,
            "key_bits_recovered": 0,
            "key_recovery_claimed": False,
            "full256_candidate_rank_claimed": False,
            "posterior_or_entropy_reduction_claimed": False,
            "joint_domain_reduction_claimed": False,
            "equal_work_time_to_hit_claimed": False,
            "tested_label": "held-out BUILD true byte at supplied coordinate",
            "unknown_key_bits_at_deployment": 256,
        },
    }
    scientific_sha256 = _sha256(_canonical_bytes(scientific))
    result = {
        **scientific,
        "recorded_at": recorded_at,
        "completed_at": datetime.now(UTC).isoformat(),
        "resources": {
            "wall_seconds": wall_seconds,
            "cpu_seconds": cpu_seconds,
            "parent_cpu_seconds": parent_cpu_seconds,
            "isolated_score_children_cpu_seconds": child_cpu_seconds,
            "process_peak_rss_bytes": peak_rss,
            "parent_peak_rss_bytes": parent_peak_rss,
            "maximum_score_child_peak_rss_bytes": child_peak_rss,
            "cpu_budget_seconds": CPU_BUDGET_SECONDS,
            "memory_budget_bytes": MEMORY_BUDGET_BYTES,
            "budget_passed": (
                cpu_seconds <= CPU_BUDGET_SECONDS and peak_rss <= MEMORY_BUDGET_BYTES
            ),
            "maximum_concurrent_cpu_processes": 2,
            "isolated_score_child_processes": TARGET_COUNT,
            "candidate_blocks": CANDIDATE_BLOCKS,
            "validation_reference_blocks": TARGET_COUNT,
            "primary_and_deranged_residual_feature_rows": 2 * CANDIDATE_BLOCKS,
            "codec_calls": 2 * CANDIDATE_BLOCKS * CODEC_FEATURES,
            "simultaneous_feature_corpus_bytes": (
                TARGET_COUNT
                * BYTE_COORDINATES
                * BYTE_VALUES
                * (2 * FEATURE_DIMENSION + 1)
                * 8
            ),
            "score_corpus_bytes": (
                TARGET_COUNT
                * len(SCORE_ARM_NAMES)
                * BYTE_COORDINATES
                * BYTE_VALUES
                * 8
            ),
        },
        "source": {
            "screen_path": str(source_path.relative_to(root)),
            "screen_sha256": _sha256(source_path.read_bytes()),
            "fast_chacha_path": str(fast_source.relative_to(root)),
            "fast_chacha_sha256": _sha256(fast_source.read_bytes()),
            "reference_chacha_path": str(reference_source.relative_to(root)),
            "reference_chacha_sha256": _sha256(reference_source.read_bytes()),
            "contract_path": str(contract_path.relative_to(root)),
            "contract_sha256": _sha256(_contract_bytes(contract_path)),
            "contract_document_sha256": _sha256(contract_path.read_bytes()),
        },
        "reproducibility": {
            "scientific_payload_sha256": scientific_sha256,
            "canonical_json": "UTF-8; sorted keys; compact separators; no NaN",
            "dynamic_timestamps_resources_and_source_hashes_excluded": True,
        },
    }
    if not cast(Mapping[str, object], result["resources"])["budget_passed"]:
        raise PublicByteManifoldError("final resource budget differs")
    return result


def main(argv: Sequence[str] | None = None) -> int:
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    if arguments:
        raise PublicByteManifoldError("this fixed scratch accepts no arguments")
    sys.stdout.write(_canonical_bytes(run()).decode("ascii") + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
