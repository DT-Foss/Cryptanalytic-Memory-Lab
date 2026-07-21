"""BUILD-only four-corner ChaCha carry-Mobius screen.

The feature path is deliberately independent of CNF, SAT, proof, RUP and
no-good state.  Attacker-derived complete keys are streamed through the exact
RFC 8439 forward trace, reduced to a fixed target-independent carry
CountSketch, and discarded.  BUILD keys are materialized only after every
feature array and hash has frozen.  The program writes nothing and emits one
canonical JSON object on stdout.
"""

from __future__ import annotations

import hashlib
import json
import math
import resource
import stat
import struct
import sys
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import numpy as np

from o1_crypto_lab import chacha_trace
from o1_crypto_lab import o1c117_chronological_rup_run as frozen_run
from o1_crypto_lab.chacha_trace import ChaChaBlockTrace, chacha20_block_trace
from o1_crypto_lab.full256_proof_pool import make_deterministic_known_target
from o1_crypto_lab.living_inverse import KEY_BITS, PublicTargetView, key_bits
from o1_crypto_lab.o1c114_parent_criticality_local_reader import (
    BUILD_FIELD_SEALS,
    BUILD_INDICES,
    BUILD_SEED,
    BUILD_SPLIT,
    BuildFieldSeal,
)


ATTEMPT_ID = "SCRATCH-APPLE-CARRY-MOBIUS-A"
SCHEMA = "o1-256-apple-carry-mobius-screen-v1"
DOMAIN = b"SCRATCH-APPLE-CARRY-MOBIUS-A-V1\0"
BACKGROUND_DOMAIN = DOMAIN + b"PUBLIC-BACKGROUND\0"
CARRY_SKETCH_DOMAIN = DOMAIN + b"GLOBAL-CARRY-COUNTSKETCH\0"
OUTPUT_SKETCH_DOMAIN = DOMAIN + b"GLOBAL-OUTPUT-COUNTSKETCH\0"
PAIR_COUNT = 128
PAIRS_PER_WORD = 16
BACKGROUND_COUNT = 4
CORNERS = ((0, 0), (0, 1), (1, 0), (1, 1))
CARRY_ADDITIONS = 20 * 16 + 16
CARRY_BITS_PER_TRACE = CARRY_ADDITIONS * 32
OUTPUT_BITS = 512
FEATURE_DIMENSION = 256
TRACED_BLOCKS = 4 * PAIR_COUNT * BACKGROUND_COUNT * len(CORNERS)
CPU_BUDGET_SECONDS = 120.0
MEMORY_BUDGET_BYTES = 192 * 1024 * 1024
ALPHA_GRID = tuple(index / 200.0 for index in range(401))
ARM_NAMES = (
    "primary",
    "degree1_i",
    "degree1_j",
    "common_mode",
    "pair_rotated",
    "target_deranged",
    "output_residual",
)
CONTROL_NAMES = ARM_NAMES[1:]
PAIR_PANEL = tuple(
    (32 * word + 2 * pair, 32 * word + 2 * pair + 1)
    for word in range(8)
    for pair in range(PAIRS_PER_WORD)
)

if (
    BUILD_INDICES != (0, 1, 2, 3)
    or len(BUILD_FIELD_SEALS) != 4
    or len(PAIR_PANEL) != PAIR_COUNT
    or len(set(PAIR_PANEL)) != PAIR_COUNT
    or len({coordinate for pair in PAIR_PANEL for coordinate in pair}) != KEY_BITS
    or CARRY_BITS_PER_TRACE != 10_752
    or TRACED_BLOCKS != 8_192
    or len(ALPHA_GRID) != 401
    or ALPHA_GRID[0] != 0.0
    or ALPHA_GRID[-1] != 2.0
):  # pragma: no cover - fixed experiment specification
    raise RuntimeError("carry-Mobius scratch specification differs")


class CarryMobiusScratchError(RuntimeError):
    """A public boundary, trace, transform, reader, or budget differs."""


@dataclass(frozen=True)
class LabelFreeTarget:
    """One target whose public-only feature arrays are frozen."""

    seal: BuildFieldSeal
    public: PublicTargetView
    features: Mapping[str, np.ndarray]
    feature_sha256: Mapping[str, str]
    background_sha256: tuple[str, ...]
    trace_digest_sha256: str
    carry_one_count: int
    output_mismatch_one_count: int


@dataclass(frozen=True)
class ReaderTarget:
    """One target after late BUILD pair-parity materialization."""

    index: int
    features: np.ndarray
    labels: np.ndarray


@dataclass(frozen=True)
class RidgeModel:
    """Training-prior intercept plus a no-bias shared feature reader."""

    intercept: float
    weights: np.ndarray
    regularization: float


def _canonical_bytes(value: object) -> bytes:
    try:
        rendered = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CarryMobiusScratchError("value is not canonical JSON") from exc
    return rendered.encode("ascii")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _root() -> Path:
    return Path(__file__).resolve().parents[1]


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as exc:
        raise CarryMobiusScratchError(f"{label} is unreadable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise CarryMobiusScratchError(f"{label} is not a regular file")
    return payload


def _peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _enforce_budget(cpu_started: float) -> None:
    if time.process_time() - cpu_started > CPU_BUDGET_SECONDS:
        raise CarryMobiusScratchError("fixed CPU budget exceeded")
    if _peak_rss_bytes() > MEMORY_BUDGET_BYTES:
        raise CarryMobiusScratchError("fixed memory budget exceeded")


def _fixed_sketch_basis(
    count: int, domain: bytes
) -> tuple[np.ndarray, np.ndarray, str]:
    buckets = np.empty(count, dtype=np.intp)
    signs = np.empty(count, dtype=np.float64)
    commitment = hashlib.sha256(domain + b"COMMITMENT\0")
    for address in range(count):
        digest = hashlib.sha256(domain + struct.pack("<I", address)).digest()
        bucket = int.from_bytes(digest[:8], "little") % FEATURE_DIMENSION
        sign = 1.0 if digest[8] & 1 else -1.0
        buckets[address] = bucket
        signs[address] = sign
        commitment.update(struct.pack("<IHB", address, bucket, int(sign > 0.0)))
    buckets.setflags(write=False)
    signs.setflags(write=False)
    return buckets, signs, commitment.hexdigest()


CARRY_BUCKETS, CARRY_SIGNS, CARRY_BASIS_SHA256 = _fixed_sketch_basis(
    CARRY_BITS_PER_TRACE, CARRY_SKETCH_DOMAIN
)
OUTPUT_BUCKETS, OUTPUT_SIGNS, OUTPUT_BASIS_SHA256 = _fixed_sketch_basis(
    OUTPUT_BITS, OUTPUT_SKETCH_DOMAIN
)


def _public_bytes(public: PublicTargetView) -> bytes:
    public.validate()
    if len(public.counter_schedule) != 1 or len(public.output_blocks) != 1:
        raise CarryMobiusScratchError("BUILD public view is not one block")
    return (
        struct.pack("<I", public.counter_schedule[0])
        + public.nonce
        + public.output_blocks[0]
    )


def _public_target(seal: BuildFieldSeal, root: Path) -> PublicTargetView:
    relative = frozen_run.SIDECAR_RELATIVE[seal.index]
    expected_sha256 = frozen_run.SIDECAR_SHA256[seal.index]
    path = (root / relative).resolve(strict=True)
    if not path.is_relative_to(root):
        raise CarryMobiusScratchError("BUILD sidecar escapes lab root")
    if _sha256(_read_regular(path, "BUILD public sidecar")) != expected_sha256:
        raise CarryMobiusScratchError("BUILD public sidecar seal differs")
    try:
        public = frozen_run._public_from_sidecar(  # noqa: SLF001
            path, seal
        )  # pyright: ignore[reportPrivateUsage]
    except Exception as exc:
        raise CarryMobiusScratchError("BUILD public sidecar parse differs") from exc
    if public.digest() != seal.public_view_sha256:
        raise CarryMobiusScratchError("BUILD public digest differs")
    return public


def _backgrounds(public: PublicTargetView) -> tuple[bytes, ...]:
    payload = _public_bytes(public)
    values = tuple(
        hashlib.shake_256(
            BACKGROUND_DOMAIN + payload + struct.pack("<I", index)
        ).digest(32)
        for index in range(BACKGROUND_COUNT)
    )
    if len(set(values)) != BACKGROUND_COUNT:
        raise CarryMobiusScratchError("public backgrounds are not unique")
    return values


def _set_pair(key: bytes, pair: tuple[int, int], values: tuple[int, int]) -> bytes:
    if len(key) != 32 or pair not in PAIR_PANEL or values not in CORNERS:
        raise CarryMobiusScratchError("corner key input differs")
    changed = bytearray(key)
    for coordinate, value in zip(pair, values, strict=True):
        mask = 1 << (coordinate % 8)
        if value:
            changed[coordinate // 8] |= mask
        else:
            changed[coordinate // 8] &= ~mask
    result = bytes(changed)
    observed = key_bits(result)
    if tuple(int(observed[index]) for index in pair) != values:
        raise CarryMobiusScratchError("corner overwrite differs")
    return result


def _carry_words(trace: ChaChaBlockTrace) -> np.ndarray:
    trace.validate()
    values = (
        tuple(mask for round_row in trace.round_carry_masks for mask in round_row)
        + trace.feedforward_carry_masks
    )
    if len(values) != CARRY_ADDITIONS:
        raise CarryMobiusScratchError("carry word count differs")
    result = np.asarray(values, dtype="<u4")
    if result.shape != (CARRY_ADDITIONS,):
        raise CarryMobiusScratchError("carry word array differs")
    return result


def _sketch_bits(
    bits: np.ndarray, buckets: np.ndarray, signs: np.ndarray, label: str
) -> np.ndarray:
    values = np.asarray(bits, dtype=np.uint8)
    if (
        values.ndim != 1
        or values.shape != buckets.shape
        or values.shape != signs.shape
        or np.any((values != 0) & (values != 1))
    ):
        raise CarryMobiusScratchError(f"{label} bit vector differs")
    result = np.bincount(
        buckets,
        weights=values.astype(np.float64, copy=False) * signs,
        minlength=FEATURE_DIMENSION,
    ).astype(np.float64, copy=False)
    if result.shape != (FEATURE_DIMENSION,) or not np.all(np.isfinite(result)):
        raise CarryMobiusScratchError(f"{label} sketch differs")
    return result


def _trace_features(
    trace: ChaChaBlockTrace, target_output: bytes
) -> tuple[np.ndarray, np.ndarray, int, int]:
    carry_words = _carry_words(trace)
    carry_bits = np.unpackbits(carry_words.view(np.uint8), bitorder="little")
    if carry_bits.shape != (CARRY_BITS_PER_TRACE,):
        raise CarryMobiusScratchError("carry bit layout differs")
    if len(target_output) != 64 or len(trace.output) != 64:
        raise CarryMobiusScratchError("output width differs")
    mismatch = bytes(
        candidate ^ target for candidate, target in zip(trace.output, target_output)
    )
    mismatch_bits = np.unpackbits(
        np.frombuffer(mismatch, dtype=np.uint8), bitorder="little"
    )
    return (
        _sketch_bits(carry_bits, CARRY_BUCKETS, CARRY_SIGNS, "carry"),
        _sketch_bits(mismatch_bits, OUTPUT_BUCKETS, OUTPUT_SIGNS, "output residual"),
        int(np.sum(carry_bits, dtype=np.uint64)),
        int(np.sum(mismatch_bits, dtype=np.uint64)),
    )


def _mobius(values: Sequence[np.ndarray]) -> np.ndarray:
    if len(values) != 4:
        raise CarryMobiusScratchError("four-corner response differs")
    # Canonical ascending-corner contrast: F11 - F10 - F01 + F00.  Keep this
    # local so a 256-byte algebraic primitive does not import the Torch-backed
    # online controller into a memory-bounded forward-trace screen.
    result = np.asarray(values[3] - values[2] - values[1] + values[0], dtype=np.float64)
    if result.shape != (FEATURE_DIMENSION,) or not np.all(np.isfinite(result)):
        raise CarryMobiusScratchError("Mobius response differs")
    return result


def _check_corner_invariants(values: Sequence[np.ndarray]) -> None:
    if len(values) != 4:
        raise CarryMobiusScratchError("corner invariant input differs")
    base = _mobius(values)
    swapped = _mobius((values[0], values[2], values[1], values[3]))
    complement_i = _mobius((values[2], values[3], values[0], values[1]))
    complement_j = _mobius((values[1], values[0], values[3], values[2]))
    complement_both = _mobius((values[3], values[2], values[1], values[0]))
    if (
        not np.array_equal(swapped, base)
        or not np.array_equal(complement_i, -base)
        or not np.array_equal(complement_j, -base)
        or not np.array_equal(complement_both, base)
    ):
        raise CarryMobiusScratchError("corner symmetry invariant differs")


def _check_synthetic_additive_zero() -> str:
    origin = np.arange(FEATURE_DIMENSION, dtype=np.float64)
    addresses = np.arange(FEATURE_DIMENSION, dtype=np.int64)
    first = ((addresses % 7) - 3).astype(np.float64)
    second = ((addresses % 11) - 5).astype(np.float64)
    corners = (origin, origin + second, origin + first, origin + first + second)
    result = _mobius(corners)
    if not np.array_equal(result, np.zeros(FEATURE_DIMENSION, dtype=np.float64)):
        raise CarryMobiusScratchError("synthetic additive response is nonzero")
    return _sha256(result.astype("<f8", copy=False).tobytes())


def _freeze_matrix(value: np.ndarray, label: str) -> np.ndarray:
    array = np.asarray(value, dtype=np.float64)
    if array.shape != (PAIR_COUNT, FEATURE_DIMENSION) or not np.all(np.isfinite(array)):
        raise CarryMobiusScratchError(f"{label} matrix differs")
    frozen = np.frombuffer(
        array.astype("<f8", copy=False).tobytes(order="C"), dtype="<f8"
    ).reshape(PAIR_COUNT, FEATURE_DIMENSION)
    frozen.setflags(write=False)
    return frozen


def _matrix_bytes(value: np.ndarray) -> bytes:
    if value.shape != (PAIR_COUNT, FEATURE_DIMENSION):
        raise CarryMobiusScratchError("feature matrix shape differs")
    return value.astype("<f8", copy=False).tobytes(order="C")


def _target_features(
    seal: BuildFieldSeal, public: PublicTargetView, cpu_started: float
) -> tuple[dict[str, np.ndarray], dict[str, object]]:
    backgrounds = _backgrounds(public)
    primary = np.zeros((PAIR_COUNT, FEATURE_DIMENSION), dtype=np.float64)
    degree1_i = np.zeros_like(primary)
    degree1_j = np.zeros_like(primary)
    common_mode = np.zeros_like(primary)
    output_residual = np.zeros_like(primary)
    trace_digest = hashlib.sha256(DOMAIN + b"TRACE-DIGESTS\0")
    carry_ones = 0
    mismatch_ones = 0
    invariant_checks = 0

    for pair_index, pair in enumerate(PAIR_PANEL):
        for background_index, background in enumerate(backgrounds):
            carry_corners: list[np.ndarray] = []
            output_corners: list[np.ndarray] = []
            for corner_index, corner in enumerate(CORNERS):
                key = _set_pair(background, pair, corner)
                trace = chacha20_block_trace(
                    key, public.counter_schedule[0], public.nonce
                )
                carry, output, carry_count, mismatch_count = _trace_features(
                    trace, public.output_blocks[0]
                )
                carry_corners.append(carry)
                output_corners.append(output)
                carry_ones += carry_count
                mismatch_ones += mismatch_count
                trace_digest.update(
                    struct.pack("<HHBB", pair_index, background_index, corner_index, 0)
                )
                trace_digest.update(bytes.fromhex(trace.digest()))
            _check_corner_invariants(carry_corners)
            invariant_checks += 1
            primary[pair_index] += _mobius(carry_corners)
            degree1_i[pair_index] += 0.5 * (
                carry_corners[2]
                + carry_corners[3]
                - carry_corners[0]
                - carry_corners[1]
            )
            degree1_j[pair_index] += 0.5 * (
                carry_corners[1]
                + carry_corners[3]
                - carry_corners[0]
                - carry_corners[2]
            )
            common_mode[pair_index] += 0.25 * sum(carry_corners)
            output_residual[pair_index] += _mobius(output_corners)
        _enforce_budget(cpu_started)

    scale = 1.0 / BACKGROUND_COUNT
    features = {
        "primary": _freeze_matrix(primary * scale, "primary"),
        "degree1_i": _freeze_matrix(degree1_i * scale, "degree1_i"),
        "degree1_j": _freeze_matrix(degree1_j * scale, "degree1_j"),
        "common_mode": _freeze_matrix(common_mode * scale, "common_mode"),
        "output_residual": _freeze_matrix(output_residual * scale, "output_residual"),
    }
    features["pair_rotated"] = _freeze_matrix(
        np.roll(
            features["primary"].reshape(8, PAIRS_PER_WORD, FEATURE_DIMENSION), 1, axis=1
        ).reshape(PAIR_COUNT, FEATURE_DIMENSION),
        "pair_rotated",
    )
    if invariant_checks != PAIR_COUNT * BACKGROUND_COUNT:
        raise CarryMobiusScratchError("corner invariant coverage differs")
    record = {
        "target_index": seal.index,
        "target_id": seal.target_id,
        "public_sha256": public.digest(),
        "public_bytes_sha256": _sha256(_public_bytes(public)),
        "background_sha256": [_sha256(value) for value in backgrounds],
        "trace_digest_sha256": trace_digest.hexdigest(),
        "traced_blocks": PAIR_COUNT * BACKGROUND_COUNT * len(CORNERS),
        "carry_one_count": carry_ones,
        "output_mismatch_one_count": mismatch_ones,
        "corner_invariant_checks": invariant_checks,
    }
    return features, record


def _freeze_targets(
    cpu_started: float,
) -> tuple[list[LabelFreeTarget], list[dict[str, object]], str]:
    root = _root().resolve(strict=True)
    partial: list[
        tuple[
            BuildFieldSeal, PublicTargetView, dict[str, np.ndarray], dict[str, object]
        ]
    ] = []
    for seal in BUILD_FIELD_SEALS:
        public = _public_target(seal, root)
        features, record = _target_features(seal, public, cpu_started)
        partial.append((seal, public, features, record))
    if tuple(row[0].index for row in partial) != BUILD_INDICES:
        raise CarryMobiusScratchError("BUILD target order differs")

    primaries = [row[2]["primary"] for row in partial]
    targets: list[LabelFreeTarget] = []
    records: list[dict[str, object]] = []
    freeze_rows: list[dict[str, object]] = []
    for position, (seal, public, feature_map, record) in enumerate(partial):
        feature_map["target_deranged"] = _freeze_matrix(
            primaries[(position + 1) % len(primaries)], "target_deranged"
        )
        if set(feature_map) != set(ARM_NAMES):
            raise CarryMobiusScratchError("feature arm inventory differs")
        ordered = {name: feature_map[name] for name in ARM_NAMES}
        hashes = {
            name: _sha256(_matrix_bytes(value)) for name, value in ordered.items()
        }
        freeze_rows.append(
            {
                "target_index": seal.index,
                "public_sha256": public.digest(),
                "feature_sha256": hashes,
            }
        )
        record["feature_sha256"] = hashes
        record["target_deranged_source_index"] = partial[(position + 1) % 4][0].index
        records.append(record)
        targets.append(
            LabelFreeTarget(
                seal=seal,
                public=public,
                features=ordered,
                feature_sha256=hashes,
                background_sha256=tuple(cast(list[str], record["background_sha256"])),
                trace_digest_sha256=cast(str, record["trace_digest_sha256"]),
                carry_one_count=cast(int, record["carry_one_count"]),
                output_mismatch_one_count=cast(
                    int, record["output_mismatch_one_count"]
                ),
            )
        )
    freeze = {
        "schema": "o1-256-apple-carry-mobius-feature-freeze-v1",
        "attempt_id": ATTEMPT_ID,
        "target_rows": freeze_rows,
        "global_carry_basis_sha256": CARRY_BASIS_SHA256,
        "global_output_basis_sha256": OUTPUT_BASIS_SHA256,
        "pair_panel_sha256": _sha256(_canonical_bytes(PAIR_PANEL)),
        "feature_basis_is_target_independent": True,
        "pair_or_target_identity_in_reader_features": False,
    }
    return targets, records, _sha256(_canonical_bytes(freeze))


def _late_labels(targets: Sequence[LabelFreeTarget]) -> tuple[np.ndarray, ...]:
    labels: list[np.ndarray] = []
    for target in targets:
        known = make_deterministic_known_target(
            seed=BUILD_SEED, split=BUILD_SPLIT, index=target.seal.index
        )
        if (
            known.target_id != target.seal.target_id
            or known.key_sha256 != target.seal.truth_key_sha256
            or known.public.digest() != target.public.digest()
            or known.public.digest() != target.seal.public_view_sha256
        ):
            raise CarryMobiusScratchError("late BUILD label seal differs")
        bits = key_bits(known._key)  # noqa: SLF001 - post-freeze BUILD label
        parity = np.asarray(
            [float(bits[left] == bits[right]) for left, right in PAIR_PANEL],
            dtype=np.float64,
        )
        if parity.shape != (PAIR_COUNT,) or np.any((parity != 0.0) & (parity != 1.0)):
            raise CarryMobiusScratchError("late pair parity differs")
        parity.setflags(write=False)
        labels.append(parity)
    return tuple(labels)


def _finite_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CarryMobiusScratchError(f"{label} is not numeric")
    converted = float(value)
    if not math.isfinite(converted):
        raise CarryMobiusScratchError(f"{label} is not finite")
    return converted


def _fit_model(targets: Sequence[ReaderTarget]) -> RidgeModel:
    if len(targets) not in (2, 3):
        raise CarryMobiusScratchError("ridge training target count differs")
    matrix = np.concatenate([target.features for target in targets], axis=0)
    labels = np.concatenate([target.labels for target in targets])
    if matrix.shape[1] != FEATURE_DIMENSION or labels.shape != (
        len(targets) * PAIR_COUNT,
    ):
        raise CarryMobiusScratchError("ridge training matrix differs")
    ones = float(np.sum(labels, dtype=np.float64))
    total = float(labels.size)
    intercept = math.log((ones + 0.5) / (total - ones + 0.5))
    signed = 2.0 * labels - 1.0
    residual = signed - math.tanh(intercept / 2.0)
    regularization = float(
        np.sum(np.square(matrix), dtype=np.float64) / FEATURE_DIMENSION
    )
    if not math.isfinite(regularization):
        raise CarryMobiusScratchError("ridge regularization is non-finite")
    if regularization == 0.0:
        weights = np.zeros(FEATURE_DIMENSION, dtype=np.float64)
    else:
        # macOS Accelerate can leave stale IEEE status flags after a finite
        # BLAS matmul and NumPy then emits spurious overflow warnings.  The
        # explicit finite checks below remain the authoritative guard.
        with np.errstate(divide="ignore", invalid="ignore", over="ignore"):
            gram = np.asarray(matrix.T @ matrix, dtype=np.float64)
            right = np.asarray(matrix.T @ residual, dtype=np.float64)
        if not np.all(np.isfinite(gram)) or not np.all(np.isfinite(right)):
            raise CarryMobiusScratchError("ridge normal equations are non-finite")
        gram = 0.5 * (gram + gram.T)
        gram.flat[:: FEATURE_DIMENSION + 1] += regularization
        try:
            weights = np.linalg.solve(gram, right)
        except np.linalg.LinAlgError as exc:
            raise CarryMobiusScratchError("ridge solve failed") from exc
    if weights.shape != (FEATURE_DIMENSION,) or not np.all(np.isfinite(weights)):
        raise CarryMobiusScratchError("ridge weights differ")
    weights[weights == 0.0] = 0.0
    weights.setflags(write=False)
    return RidgeModel(intercept, weights, regularization)


def _raw_logits(model: RidgeModel, target: ReaderTarget) -> np.ndarray:
    with np.errstate(divide="ignore", invalid="ignore", over="ignore"):
        values = np.asarray(target.features @ model.weights, dtype=np.float64)
    if values.shape != (PAIR_COUNT,) or not np.all(np.isfinite(values)):
        raise CarryMobiusScratchError("reader logits differ")
    return values


def _select_alpha(training: Sequence[ReaderTarget]) -> tuple[float, int]:
    if len(training) != 3:
        raise CarryMobiusScratchError("inner target count differs")
    raw_rows: list[np.ndarray] = []
    offsets: list[np.ndarray] = []
    labels: list[np.ndarray] = []
    for held in training:
        inner = tuple(target for target in training if target.index != held.index)
        model = _fit_model(inner)
        raw_rows.append(_raw_logits(model, held))
        offsets.append(np.full(PAIR_COUNT, model.intercept, dtype=np.float64))
        labels.append(held.labels)
    raw = np.concatenate(raw_rows)
    offset = np.concatenate(offsets)
    truth = np.concatenate(labels)
    best_alpha = ALPHA_GRID[0]
    best_nll = math.inf
    for alpha in ALPHA_GRID:
        logits = offset + alpha * raw
        nll = float(
            np.mean(np.logaddexp(0.0, logits) - truth * logits, dtype=np.float64)
        )
        if nll < best_nll:
            best_nll = nll
            best_alpha = alpha
    return best_alpha, len(ALPHA_GRID) * truth.size


def _fold(targets: Sequence[ReaderTarget], held_index: int) -> dict[str, object]:
    held_rows = [target for target in targets if target.index == held_index]
    training = tuple(target for target in targets if target.index != held_index)
    if len(held_rows) != 1 or len(training) != 3:
        raise CarryMobiusScratchError("outer target split differs")
    held = held_rows[0]
    alpha, alpha_evaluations = _select_alpha(training)
    model = _fit_model(training)
    baseline = np.full(PAIR_COUNT, model.intercept, dtype=np.float64)
    logits = baseline + alpha * _raw_logits(model, held)
    losses = np.logaddexp(0.0, logits) - held.labels * logits
    base_losses = np.logaddexp(0.0, baseline) - held.labels * baseline
    nll = float(np.mean(losses, dtype=np.float64))
    base_nll = float(np.mean(base_losses, dtype=np.float64))
    effective = alpha * model.weights
    return {
        "target_index": held.index,
        "training_indices": [target.index for target in training],
        "nll": nll,
        "base_nll": base_nll,
        "base_gain": base_nll - nll,
        "correct": int(np.sum((logits > 0.0) == held.labels.astype(np.bool_))),
        "relations": PAIR_COUNT,
        "alpha": alpha,
        "alpha_relation_evaluations": alpha_evaluations,
        "training_prior_intercept": model.intercept,
        "regularization": model.regularization,
        "effective_readout_bytes": FEATURE_DIMENSION * 8,
        "effective_readout_sha256": _sha256(
            effective.astype("<f8", copy=False).tobytes()
        ),
    }


def _evaluate_arms(
    targets: Sequence[LabelFreeTarget], labels: Sequence[np.ndarray]
) -> dict[str, dict[str, object]]:
    summaries: dict[str, dict[str, object]] = {}
    for arm in ARM_NAMES:
        corpus = tuple(
            ReaderTarget(target.seal.index, target.features[arm], label)
            for target, label in zip(targets, labels, strict=True)
        )
        folds = [_fold(corpus, held) for held in BUILD_INDICES]
        mean_nll = float(
            np.mean([_finite_float(row["nll"], "fold NLL") for row in folds])
        )
        mean_base = float(
            np.mean([_finite_float(row["base_nll"], "fold base NLL") for row in folds])
        )
        summaries[arm] = {
            "folds": folds,
            "mean_nll": mean_nll,
            "mean_base_nll": mean_base,
            "base_gain": mean_base - mean_nll,
            "correct": sum(cast(int, row["correct"]) for row in folds),
            "relations": 4 * PAIR_COUNT,
            "alphas": [_finite_float(row["alpha"], "fold alpha") for row in folds],
            "positive_gain_and_alpha_folds": sum(
                _finite_float(row["base_gain"], "fold gain") > 0.0
                and _finite_float(row["alpha"], "fold alpha") > 0.0
                for row in folds
            ),
        }
    return summaries


def _control_margins(
    arms: Mapping[str, Mapping[str, object]],
) -> dict[str, dict[str, object]]:
    primary_folds = cast(Sequence[Mapping[str, object]], arms["primary"]["folds"])
    rows: dict[str, dict[str, object]] = {}
    for control in CONTROL_NAMES:
        control_folds = cast(Sequence[Mapping[str, object]], arms[control]["folds"])
        margins = [
            _finite_float(control_row["nll"], "control NLL")
            - _finite_float(primary_row["nll"], "primary NLL")
            for primary_row, control_row in zip(
                primary_folds, control_folds, strict=True
            )
        ]
        rows[control] = {
            "fold_nll_margins_control_minus_primary": margins,
            "mean_nll_margin_control_minus_primary": float(np.mean(margins)),
            "primary_better_folds": sum(value > 0.0 for value in margins),
        }
    return rows


def _classification(
    arms: Mapping[str, Mapping[str, object]],
    margins: Mapping[str, Mapping[str, object]],
) -> tuple[str, dict[str, object]]:
    primary = arms["primary"]
    strong = (
        _finite_float(primary["base_gain"], "primary gain") >= 0.002
        and cast(int, primary["positive_gain_and_alpha_folds"]) >= 3
        and cast(int, primary["correct"]) >= 280
        and all(
            _finite_float(row["mean_nll_margin_control_minus_primary"], "margin")
            >= 0.001
            and cast(int, row["primary_better_folds"]) >= 3
            for row in margins.values()
        )
    )
    breadcrumb = _finite_float(primary["base_gain"], "primary gain") > 0.0 and all(
        _finite_float(row["mean_nll_margin_control_minus_primary"], "margin") > 0.0
        for row in margins.values()
    )
    if strong:
        label = "STRONG_CARRY_MOBIUS_PAIR_SIGNAL"
    elif breadcrumb:
        label = "CARRY_MOBIUS_PAIR_BREADCRUMB"
    else:
        label = "NO_CARRY_MOBIUS_PAIR_SIGNAL"
    gate = {
        "strong_passed": strong,
        "breadcrumb_passed": breadcrumb,
        "minimum_primary_base_gain_nat_per_relation": 0.002,
        "minimum_positive_gain_and_alpha_folds": 3,
        "minimum_pooled_correct_of_512": 280,
        "minimum_mean_margin_over_each_control": 0.001,
        "minimum_primary_better_folds_per_control": 3,
    }
    return label, gate


def run() -> dict[str, object]:
    wall_started = time.monotonic()
    cpu_started = time.process_time()
    recorded_at = datetime.now(UTC).isoformat()
    synthetic_zero_sha256 = _check_synthetic_additive_zero()
    targets, target_records, feature_freeze_sha256 = _freeze_targets(cpu_started)

    # This is the first call path that materializes any BUILD key bytes.
    labels = _late_labels(targets)
    if len(labels) != 4:
        raise CarryMobiusScratchError("late label target count differs")
    for record, label in zip(target_records, labels, strict=True):
        record["pair_parity_equal_count"] = int(np.sum(label, dtype=np.float64))
        record["pair_parity_unequal_count"] = PAIR_COUNT - cast(
            int, record["pair_parity_equal_count"]
        )

    arms = _evaluate_arms(targets, labels)
    margins = _control_margins(arms)
    classification, gate = _classification(arms, margins)
    _enforce_budget(cpu_started)
    cpu_seconds = time.process_time() - cpu_started
    wall_seconds = time.monotonic() - wall_started
    peak_rss = _peak_rss_bytes()
    source_path = Path(__file__).resolve()
    root = _root().resolve(strict=True)
    trace_source = Path(chacha_trace.__file__).resolve(strict=True)
    if not source_path.is_relative_to(root) or not trace_source.is_relative_to(root):
        raise CarryMobiusScratchError("source path escapes lab root")

    scientific: dict[str, object] = {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "scope": "BUILD_ONLY_STAGE_A_SCRATCH",
        "hypothesis": (
            "exact four-corner forward-carry interactions contain transferable "
            "pair-parity information absent from additive unary effects"
        ),
        "mechanism": {
            "primitive": "RFC 8439 ChaCha20 block, 20 rounds",
            "mobius": "F11-F10-F01+F00",
            "pair_panel": "(32*w+2*b,32*w+2*b+1), w=0..7, b=0..15",
            "pair_count": PAIR_COUNT,
            "backgrounds_per_target": BACKGROUND_COUNT,
            "background_source": "SHAKE256(domain || canonical public bytes || r)",
            "corners": [list(value) for value in CORNERS],
            "carry_addresses_per_trace": CARRY_BITS_PER_TRACE,
            "carry_additions_per_trace": CARRY_ADDITIONS,
            "countsketch_buckets": FEATURE_DIMENSION,
            "carry_countsketch_basis_sha256": CARRY_BASIS_SHA256,
            "output_countsketch_basis_sha256": OUTPUT_BASIS_SHA256,
            "feature_basis_is_target_independent": True,
            "pair_or_target_identity_in_reader_features": False,
            "solver_or_proof_features": False,
        },
        "controls": list(CONTROL_NAMES),
        "invariants": {
            "endpoint_swap_preserves_mobius": True,
            "one_endpoint_complement_negates_mobius": True,
            "both_endpoint_complement_preserves_mobius": True,
            "synthetic_additive_response_exact_zero": True,
            "synthetic_zero_sha256": synthetic_zero_sha256,
            "actual_corner_checks": 4 * PAIR_COUNT * BACKGROUND_COUNT,
        },
        "lifecycle": {
            "feature_freeze_sha256": feature_freeze_sha256,
            "all_feature_arrays_and_hashes_before_labels": True,
            "labels_materialized": 4,
            "development_label_reads": 0,
            "fresh_targets": 0,
            "page_burns": 0,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "network_access": False,
            "target_trace_inputs": 0,
            "cnf_solver_proof_or_no_good_inputs": 0,
            "mps_or_gpu": False,
        },
        "targets": target_records,
        "arms": arms,
        "paired_control_margins": margins,
        "classification": classification,
        "classification_gate": gate,
        "claim_boundary": {
            "key_bits_recovered": 0,
            "key_recovery_claimed": False,
            "posterior_or_entropy_reduction_claimed": False,
            "tested_label": "BUILD pair parity only",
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
            "process_peak_rss_bytes": peak_rss,
            "cpu_budget_seconds": CPU_BUDGET_SECONDS,
            "memory_budget_bytes": MEMORY_BUDGET_BYTES,
            "budget_passed": (
                cpu_seconds <= CPU_BUDGET_SECONDS and peak_rss <= MEMORY_BUDGET_BYTES
            ),
            "cpu_processes": 1,
            "traced_blocks": TRACED_BLOCKS,
            "attacker_feature_traced_blocks": TRACED_BLOCKS,
            "post_freeze_truth_seal_checks": 4,
            "carry_bit_observations": TRACED_BLOCKS * CARRY_BITS_PER_TRACE,
            "current_pair_feature_state_bytes": FEATURE_DIMENSION * 8,
            "effective_readout_bytes": FEATURE_DIMENSION * 8,
            "simultaneous_feature_corpus_bytes": (
                len(ARM_NAMES) * 4 * PAIR_COUNT * FEATURE_DIMENSION * 8
            ),
        },
        "source": {
            "screen_path": str(source_path.relative_to(root)),
            "screen_sha256": _sha256(source_path.read_bytes()),
            "trace_path": str(trace_source.relative_to(root)),
            "trace_sha256": _sha256(trace_source.read_bytes()),
        },
        "reproducibility": {
            "scientific_payload_sha256": scientific_sha256,
            "canonical_json": "UTF-8; sorted keys; compact separators; no NaN",
            "dynamic_timestamps_resources_and_source_hashes_excluded": True,
        },
    }
    if not cast(Mapping[str, object], result["resources"])["budget_passed"]:
        raise CarryMobiusScratchError("final resource budget differs")
    return result


def main(argv: Sequence[str] | None = None) -> int:
    arguments = tuple(sys.argv[1:] if argv is None else argv)
    if arguments:
        raise CarryMobiusScratchError("this fixed scratch accepts no arguments")
    sys.stdout.write(_canonical_bytes(run()).decode("ascii") + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
