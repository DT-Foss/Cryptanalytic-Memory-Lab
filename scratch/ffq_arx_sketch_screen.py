#!/usr/bin/env python3
"""One-shot public Full20 feed-forward-quotient ARX sketch screen.

The deployment encoder accepts only ``PublicTargetView`` objects.  For public
lanes it removes the known feed-forward word.  For the eight key lanes it sets
block zero to zero and subtracts block-zero output from subsequent blocks,
thereby cancelling the shared unknown key translation exactly.  A matched raw
output arm uses the same fixed feature order, SHAKE CountSketch, Ridge readout,
panels and work.  ``--smoke`` is lifecycle-only and cannot support a claim.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import math
import resource
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Mapping, Sequence

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from o1_crypto_lab.chacha_trace import UINT32_MASK, chacha20_blocks  # noqa: E402
from o1_crypto_lab.living_inverse import (  # noqa: E402
    PublicTargetView,
    bits_to_key,
    key_bits,
)


ATTEMPT_ID: Final = "SCRATCH-FFQ-ARX-SKETCH-A"
SCHEMA: Final = "o1-256-public-ffq-arx-sketch-screen-v1"
BLOCKS: Final = 8
ROUNDS: Final = 20
LANES: Final = 16
WORD_BITS: Final = 32
KEY_BITS: Final = 256
SKETCH_DIMENSION: Final = 512
RIDGE_LAMBDA: Final = 32.0
ALPHAS: Final = (0.0, 0.25, 0.5, 1.0, 2.0, 4.0)
ROTATIONS: Final = (7, 8, 12, 16)
SCIENCE_TRAIN: Final = 2048
SCIENCE_CALIBRATION: Final = 256
SCIENCE_HOLDOUT: Final = 256
SCIENCE_TOP_K: Final = 256
JOINT_DECOYS: Final = 4096
HOLDOUT_FOLDS: Final = 4
JOINT_DECOY_SEED: Final = 0xFF0A2026
DATA_DOMAIN: Final = b"O1-256-FFQ-ARX-SKETCH-A-V1"
CONSTANTS: Final = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)

BIT_SIGN_FEATURES: Final = BLOCKS * LANES * WORD_BITS
ADJACENT_BIT_FEATURES: Final = BLOCKS * LANES * (WORD_BITS - 1)
ROTATION_PRODUCT_FEATURES: Final = len(ROTATIONS) * BLOCKS * LANES * WORD_BITS
CROSS_BLOCK_FEATURES: Final = (BLOCKS - 1) * LANES * WORD_BITS
PUBLIC_BIT_FEATURES: Final = BLOCKS * WORD_BITS + 3 * WORD_BITS
FEATURE_COUNT: Final = (
    BIT_SIGN_FEATURES
    + ADJACENT_BIT_FEATURES
    + ROTATION_PRODUCT_FEATURES
    + CROSS_BLOCK_FEATURES
    + PUBLIC_BIT_FEATURES
)
if FEATURE_COUNT != 28_384:
    raise AssertionError("frozen feature count differs")


class FFQScreenError(RuntimeError):
    """A public boundary, frozen feature, fit, or metric contract differs."""


def _progress(message: str) -> None:
    print(f"[{ATTEMPT_ID}] {message}", file=sys.stderr, flush=True)


def _canonical_bytes(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise FFQScreenError("value is not canonical finite ASCII JSON") from exc


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256(path.read_bytes())


def _rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _array_sha256(array: np.ndarray) -> str:
    value = np.asarray(array)
    header = _canonical_bytes({"dtype": value.dtype.str, "shape": list(value.shape)})
    return _sha256(header + b"\0" + np.ascontiguousarray(value).tobytes())


def _feature_manifest_sha256() -> str:
    """Hash every frozen semantic row, not only aggregate family lengths."""

    rows: list[list[object]] = []
    offset = 0
    for block in range(BLOCKS):
        for lane in range(LANES):
            for bit in range(WORD_BITS):
                rows.append([offset, "bit_sign", block, lane, bit])
                offset += 1
    for block in range(BLOCKS):
        for lane in range(LANES):
            for bit in range(WORD_BITS - 1):
                rows.append([offset, "adjacent_bit_product", block, lane, bit, bit + 1])
                offset += 1
    for rotation in ROTATIONS:
        for block in range(BLOCKS):
            for lane in range(LANES):
                for bit in range(WORD_BITS):
                    rows.append(
                        [
                            offset,
                            "rotation_product",
                            rotation,
                            block,
                            lane,
                            bit,
                            (bit + rotation) % WORD_BITS,
                        ]
                    )
                    offset += 1
    for block in range(BLOCKS - 1):
        for lane in range(LANES):
            for bit in range(WORD_BITS):
                rows.append(
                    [
                        offset,
                        "adjacent_block_product",
                        block,
                        block + 1,
                        lane,
                        bit,
                    ]
                )
                offset += 1
    for block in range(BLOCKS):
        for bit in range(WORD_BITS):
            rows.append([offset, "counter_bit_sign", block, bit])
            offset += 1
    for nonce_word in range(3):
        for bit in range(WORD_BITS):
            rows.append([offset, "nonce_bit_sign", nonce_word, bit])
            offset += 1
    if offset != FEATURE_COUNT or len(rows) != FEATURE_COUNT:
        raise FFQScreenError("explicit feature manifest length differs")
    return _sha256(
        _canonical_bytes(
            {
                "schema": "o1-256-ffq-arx-feature-manifest-v1",
                "rows": rows,
            }
        )
    )


FEATURE_MANIFEST_SHA256: Final = _feature_manifest_sha256()


@dataclass(frozen=True)
class LabeledExample:
    public: PublicTargetView
    key: bytes
    example_id: str

    def validate(self) -> None:
        self.public.validate()
        if self.public.block_count != BLOCKS:
            raise FFQScreenError("example block count differs")
        if not isinstance(self.key, bytes) or len(self.key) != 32:
            raise FFQScreenError("example key differs")
        if not self.example_id:
            raise FFQScreenError("example identity is empty")
        if (
            chacha20_blocks(
                self.key,
                self.public.counter_schedule[0],
                self.public.nonce,
                BLOCKS,
            )
            != self.public.output_blocks
        ):
            raise FFQScreenError("example public relation differs")


def _domain_material(split: str, index: int, size: int) -> bytes:
    if split not in {"train", "calibration", "holdout"}:
        raise FFQScreenError("corpus split differs")
    if index < 0 or size < 1:
        raise FFQScreenError("corpus derivation request differs")
    return hashlib.shake_256(
        DATA_DOMAIN
        + b"\0CORPUS\0"
        + split.encode("ascii")
        + b"\0"
        + struct.pack("<Q", index)
    ).digest(size)


def _example(split: str, index: int) -> LabeledExample:
    material = _domain_material(split, index, 48)
    key = material[:32]
    counter = int.from_bytes(material[32:36], "little") % (UINT32_MASK - BLOCKS + 2)
    nonce = material[36:48]
    public = PublicTargetView(
        counter_schedule=tuple(counter + offset for offset in range(BLOCKS)),
        nonce=nonce,
        output_blocks=chacha20_blocks(key, counter, nonce, BLOCKS),
    )
    row = LabeledExample(public=public, key=key, example_id=f"{split}-{index:06d}")
    row.validate()
    return row


def build_corpus(
    train_count: int, calibration_count: int, holdout_count: int
) -> tuple[
    tuple[LabeledExample, ...],
    tuple[LabeledExample, ...],
    tuple[LabeledExample, ...],
]:
    if train_count < 2 or calibration_count < 1 or holdout_count < 4:
        raise FFQScreenError("corpus sizes differ")
    if holdout_count % HOLDOUT_FOLDS:
        raise FFQScreenError("holdout is not four equal folds")
    train = tuple(_example("train", index) for index in range(train_count))
    calibration = tuple(
        _example("calibration", index) for index in range(calibration_count)
    )
    holdout = tuple(_example("holdout", index) for index in range(holdout_count))
    identities = [row.example_id for row in (*train, *calibration, *holdout)]
    if len(identities) != len(set(identities)):
        raise FFQScreenError("corpus identities overlap")
    return train, calibration, holdout


def _countsketch_mapping() -> tuple[np.ndarray, np.ndarray, str]:
    material = hashlib.shake_256(
        DATA_DOMAIN
        + b"\0SIGNED-COUNTSKETCH\0"
        + struct.pack("<II", FEATURE_COUNT, SKETCH_DIMENSION)
    ).digest(FEATURE_COUNT * 8)
    words = np.frombuffer(material, dtype="<u8")
    buckets = (words & np.uint64(SKETCH_DIMENSION - 1)).astype(np.int64)
    signs = np.where((words >> np.uint64(63)) != 0, 1.0, -1.0).astype(np.float64)
    if (
        words.shape != (FEATURE_COUNT,)
        or buckets.shape != (FEATURE_COUNT,)
        or signs.shape != (FEATURE_COUNT,)
        or int(buckets.min()) < 0
        or int(buckets.max()) >= SKETCH_DIMENSION
        or set(np.unique(signs)) != {-1.0, 1.0}
    ):
        raise FFQScreenError("CountSketch mapping differs")
    digest = _sha256(
        np.ascontiguousarray(buckets.astype("<u2")).tobytes()
        + np.ascontiguousarray(signs.astype(np.int8)).tobytes()
    )
    return buckets, signs, digest


COUNT_SKETCH_BUCKETS, COUNT_SKETCH_SIGNS, COUNT_SKETCH_SHA256 = _countsketch_mapping()


def _output_words(public: PublicTargetView) -> np.ndarray:
    if type(public) is not PublicTargetView:
        raise FFQScreenError("deployment input is not PublicTargetView")
    public.validate()
    if public.block_count != BLOCKS:
        raise FFQScreenError("deployment block count differs")
    words = np.asarray(
        [struct.unpack("<16I", block) for block in public.output_blocks],
        dtype=np.uint32,
    )
    if words.shape != (BLOCKS, LANES):
        raise FFQScreenError("public output word panel differs")
    return words


def _view_words(public: PublicTargetView, arm: str) -> np.ndarray:
    output = _output_words(public)
    if arm == "raw":
        return output
    if arm != "quotient":
        raise FFQScreenError("feature arm differs")
    nonce_words = struct.unpack("<3I", public.nonce)
    initial_public = np.zeros((BLOCKS, LANES), dtype=np.uint32)
    initial_public[:, 0:4] = np.asarray(CONSTANTS, dtype=np.uint32)
    initial_public[:, 12] = np.asarray(public.counter_schedule, dtype=np.uint32)
    initial_public[:, 13:16] = np.asarray(nonce_words, dtype=np.uint32)
    quotient = np.zeros_like(output)
    public_lanes = (0, 1, 2, 3, 12, 13, 14, 15)
    quotient[:, public_lanes] = (
        output[:, public_lanes].astype(np.uint64)
        - initial_public[:, public_lanes].astype(np.uint64)
    ).astype(np.uint32)
    quotient[0, 4:12] = 0
    quotient[1:, 4:12] = (
        output[1:, 4:12].astype(np.uint64) - output[0:1, 4:12].astype(np.uint64)
    ).astype(np.uint32)
    if np.any(quotient[0, 4:12] != 0):
        raise FFQScreenError("key-lane quotient anchor differs")
    return quotient


def _word_signs(words: np.ndarray) -> np.ndarray:
    if words.shape != (BLOCKS, LANES) or words.dtype != np.uint32:
        raise FFQScreenError("word sign input differs")
    shifts = np.arange(WORD_BITS, dtype=np.uint32)
    bits = ((words[..., None] >> shifts) & np.uint32(1)).astype(np.int8)
    signs = (2 * bits - 1).astype(np.int8)
    if signs.shape != (BLOCKS, LANES, WORD_BITS):
        raise FFQScreenError("word sign field differs")
    return signs


def _public_bit_signs(public: PublicTargetView) -> np.ndarray:
    values = np.asarray(
        (*public.counter_schedule, *struct.unpack("<3I", public.nonce)),
        dtype=np.uint32,
    )
    shifts = np.arange(WORD_BITS, dtype=np.uint32)
    bits = ((values[:, None] >> shifts) & np.uint32(1)).astype(np.int8)
    result = (2 * bits - 1).reshape(-1).astype(np.int8)
    if result.shape != (PUBLIC_BIT_FEATURES,):
        raise FFQScreenError("counter/nonce feature panel differs")
    return result


def _feature_vector(public: PublicTargetView, arm: str) -> np.ndarray:
    signs = _word_signs(_view_words(public, arm))
    chunks = [
        signs.reshape(-1),
        (signs[..., :-1] * signs[..., 1:]).reshape(-1),
    ]
    chunks.extend(
        (signs * np.roll(signs, -rotation, axis=-1)).reshape(-1)
        for rotation in ROTATIONS
    )
    chunks.extend(
        (
            (signs[:-1] * signs[1:]).reshape(-1),
            _public_bit_signs(public),
        )
    )
    result = np.concatenate(chunks).astype(np.int8, copy=False)
    if result.shape != (FEATURE_COUNT,) or np.any(np.abs(result) != 1):
        raise FFQScreenError("frozen signed feature stream differs")
    return result


def sketch_public_views(
    public_views: Sequence[PublicTargetView], arm: str
) -> np.ndarray:
    """Deployment encoder: the signature cannot represent keys or traces."""

    if not public_views:
        raise FFQScreenError("public encoder requires examples")
    result = np.empty((len(public_views), SKETCH_DIMENSION), dtype=np.float64)
    for index, public in enumerate(public_views):
        features = _feature_vector(public, arm)
        result[index] = np.bincount(
            COUNT_SKETCH_BUCKETS,
            weights=features.astype(np.float64, copy=False) * COUNT_SKETCH_SIGNS,
            minlength=SKETCH_DIMENSION,
        )
    if not np.isfinite(result).all():
        raise FFQScreenError("CountSketch output is not finite")
    return result


@dataclass(frozen=True)
class RidgeModel:
    arm: str
    feature_mean: np.ndarray
    label_mean: np.ndarray
    weights: np.ndarray
    regularization: float
    model_sha256: str


def _model_sha256(
    arm: str,
    feature_mean: np.ndarray,
    label_mean: np.ndarray,
    weights: np.ndarray,
) -> str:
    return _sha256(
        arm.encode("ascii")
        + b"\0"
        + np.ascontiguousarray(feature_mean.astype("<f8")).tobytes()
        + np.ascontiguousarray(label_mean.astype("<f8")).tobytes()
        + np.ascontiguousarray(weights.astype("<f8")).tobytes()
        + struct.pack("<d", RIDGE_LAMBDA)
    )


def fit_ridge(arm: str, features: np.ndarray, signed_labels: np.ndarray) -> RidgeModel:
    if (
        arm not in {"quotient", "raw"}
        or features.ndim != 2
        or features.shape[1] != SKETCH_DIMENSION
        or signed_labels.shape != (features.shape[0], KEY_BITS)
        or not np.isfinite(features).all()
        or not np.isfinite(signed_labels).all()
    ):
        raise FFQScreenError("Ridge training panel differs")
    feature_mean = features.mean(axis=0)
    label_mean = signed_labels.mean(axis=0)
    centered_features = features - feature_mean
    centered_labels = signed_labels - label_mean
    # NumPy 2.2 on macOS can expose stale Accelerate FP flags through the
    # ``matmul`` ufunc for these finite panels.  ``dot`` is the same frozen
    # contraction and returns without the false divide/overflow diagnostics.
    gram = np.dot(centered_features.T, centered_features)
    gram.flat[:: SKETCH_DIMENSION + 1] += RIDGE_LAMBDA
    right = np.dot(centered_features.T, centered_labels)
    try:
        weights = np.linalg.solve(gram, right)
    except np.linalg.LinAlgError as exc:
        raise FFQScreenError("Ridge solve failed") from exc
    if weights.shape != (SKETCH_DIMENSION, KEY_BITS) or not np.isfinite(weights).all():
        raise FFQScreenError("Ridge weights differ")
    return RidgeModel(
        arm=arm,
        feature_mean=feature_mean,
        label_mean=label_mean,
        weights=weights,
        regularization=RIDGE_LAMBDA,
        model_sha256=_model_sha256(arm, feature_mean, label_mean, weights),
    )


def predict_logits(model: RidgeModel, features: np.ndarray) -> np.ndarray:
    if features.ndim != 2 or features.shape[1] != SKETCH_DIMENSION:
        raise FFQScreenError("Ridge inference panel differs")
    logits = model.label_mean + np.dot(features - model.feature_mean, model.weights)
    if logits.shape != (features.shape[0], KEY_BITS) or not np.isfinite(logits).all():
        raise FFQScreenError("Ridge logits differ")
    return logits


def _labels(rows: Sequence[LabeledExample]) -> np.ndarray:
    return np.stack([key_bits(row.key) for row in rows]).astype(np.float64)


def _signed_labels(rows: Sequence[LabeledExample]) -> np.ndarray:
    return 2.0 * _labels(rows) - 1.0


def _nll_bits(logits: np.ndarray, labels: np.ndarray) -> np.ndarray:
    if logits.shape != labels.shape or logits.ndim != 2:
        raise FFQScreenError("NLL arrays differ")
    nats = np.logaddexp(0.0, logits) - labels * logits
    return nats.sum(axis=1) / math.log(2.0)


def choose_alpha(
    logits: np.ndarray, labels: np.ndarray
) -> tuple[float, list[dict[str, float]]]:
    rows: list[dict[str, float]] = []
    best: tuple[float, float] | None = None
    for alpha in ALPHAS:
        code_length = float(_nll_bits(alpha * logits, labels).mean())
        rows.append({"alpha": alpha, "mean_code_length_bits": code_length})
        candidate = (code_length, alpha)
        if best is None or candidate < best:
            best = candidate
    if best is None:
        raise AssertionError("calibration grid is empty")
    return best[1], rows


def _byte_order(public: PublicTargetView, byte_index: int, value: int) -> bytes:
    return hashlib.shake_256(
        DATA_DOMAIN
        + b"\0BYTE-TIE-ORDER\0"
        + bytes.fromhex(public.digest())
        + struct.pack("<HB", byte_index, value)
    ).digest(16)


def _byte_ranks(logits: np.ndarray, key: bytes, public: PublicTargetView) -> list[int]:
    ranks: list[int] = []
    values = np.arange(256, dtype=np.uint16)
    value_bits = ((values[:, None] >> np.arange(8, dtype=np.uint16)) & 1).astype(
        np.float64
    )
    for byte_index in range(32):
        local = logits[8 * byte_index : 8 * (byte_index + 1)]
        scores = np.dot(value_bits, local)
        truth = key[byte_index]
        truth_score = float(scores[truth])
        truth_order = _byte_order(public, byte_index, truth)
        rank = 1
        for value in range(256):
            if scores[value] > truth_score or (
                scores[value] == truth_score
                and _byte_order(public, byte_index, value) < truth_order
            ):
                rank += 1
        ranks.append(rank)
    return ranks


def _decoy_keys(public: PublicTargetView, count: int) -> tuple[bytes, ...]:
    """Derive an ordered unique candidate panel without access to the truth."""

    if count < 1:
        raise FFQScreenError("decoy request differs")
    public_digest = bytes.fromhex(public.digest())
    seen: set[bytes] = set()
    result: list[bytes] = []
    ordinal = 0
    while len(result) < count:
        candidate = hashlib.shake_256(
            DATA_DOMAIN
            + b"\0JOINT-DECOY\0"
            + public_digest
            + struct.pack("<QI", JOINT_DECOY_SEED, ordinal)
        ).digest(32)
        ordinal += 1
        if candidate in seen:
            continue
        seen.add(candidate)
        result.append(candidate)
    return tuple(result)


def _joint_order(public: PublicTargetView, candidate: bytes) -> bytes:
    return hashlib.shake_256(
        DATA_DOMAIN
        + b"\0JOINT-TIE-ORDER\0"
        + bytes.fromhex(public.digest())
        + candidate
    ).digest(16)


def _truth_rank(
    logits: np.ndarray,
    public: PublicTargetView,
    truth: bytes,
    decoys: Sequence[bytes],
) -> int:
    candidates = (*decoys, truth)
    bits = np.stack([key_bits(candidate) for candidate in candidates]).astype(
        np.float64
    )
    scores = np.dot(bits, logits)
    truth_score = float(scores[-1])
    truth_order = _joint_order(public, truth)
    rank = 1
    for index, candidate in enumerate(candidates[:-1]):
        if scores[index] > truth_score or (
            scores[index] == truth_score
            and _joint_order(public, candidate) < truth_order
        ):
            rank += 1
    return rank


def _top_k_keys(logits: np.ndarray, limit: int) -> tuple[bytes, ...]:
    if logits.shape != (KEY_BITS,) or not 1 <= limit <= JOINT_DECOYS:
        raise FFQScreenError("top-K request differs")
    logp1 = -np.logaddexp(0.0, -logits)
    logp0 = -np.logaddexp(0.0, logits)
    beam: list[tuple[float, int]] = [(0.0, 0)]
    for coordinate in range(KEY_BITS):
        candidates: list[tuple[float, int]] = []
        bit_mask = 1 << coordinate
        for score, value in beam:
            candidates.append((score + float(logp0[coordinate]), value))
            candidates.append((score + float(logp1[coordinate]), value | bit_mask))
        beam = heapq.nlargest(limit, candidates, key=lambda row: (row[0], -row[1]))
    return tuple(value.to_bytes(32, "little") for _score, value in beam)


def freeze_candidate_panels(
    public_views: Sequence[PublicTargetView],
    arm_logits: Mapping[str, np.ndarray],
    *,
    top_k: int,
) -> tuple[
    tuple[tuple[bytes, ...], ...],
    dict[str, tuple[tuple[bytes, ...], ...]],
    dict[str, object],
]:
    """Freeze decoys and factorized beams before any holdout label is read."""

    if set(arm_logits) != {"quotient", "raw"}:
        raise FFQScreenError("candidate-freeze arm panel differs")
    decoy_panels = tuple(_decoy_keys(public, JOINT_DECOYS) for public in public_views)
    if any(len(panel) != len(set(panel)) for panel in decoy_panels):
        raise FFQScreenError("public decoy panel is not unique")
    beam_panels: dict[str, tuple[tuple[bytes, ...], ...]] = {}
    for arm in ("quotient", "raw"):
        logits = arm_logits[arm]
        if logits.shape != (len(public_views), KEY_BITS):
            raise FFQScreenError("candidate-freeze logits differ")
        beams = tuple(_top_k_keys(row, top_k) for row in logits)
        if any(len(panel) != top_k or len(panel) != len(set(panel)) for panel in beams):
            raise FFQScreenError("factorized beam panel differs")
        beam_panels[arm] = beams
    decoy_hashes = tuple(_sha256(b"".join(panel)) for panel in decoy_panels)
    beam_hashes = {
        arm: tuple(_sha256(b"".join(panel)) for panel in beam_panels[arm])
        for arm in ("quotient", "raw")
    }
    freeze: dict[str, object] = {
        "joint_decoy_seed": JOINT_DECOY_SEED,
        "joint_decoys_per_target": JOINT_DECOYS,
        "ordered_decoy_panel_sha256": _sha256(_canonical_bytes(decoy_hashes)),
        "ordered_decoy_target_sha256": list(decoy_hashes),
        "factorized_top_k": top_k,
        "beam_panel_sha256": {
            arm: _sha256(_canonical_bytes(beam_hashes[arm]))
            for arm in ("quotient", "raw")
        },
        "beam_target_sha256": {
            arm: list(beam_hashes[arm]) for arm in ("quotient", "raw")
        },
    }
    freeze["candidate_freeze_sha256"] = _sha256(_canonical_bytes(freeze))
    return decoy_panels, beam_panels, freeze


def _verified(public: PublicTargetView, candidate: bytes) -> bool:
    first = chacha20_blocks(candidate, public.counter_schedule[0], public.nonce, 1)
    if first[0] != public.output_blocks[0]:
        return False
    return (
        chacha20_blocks(candidate, public.counter_schedule[0], public.nonce, BLOCKS)
        == public.output_blocks
    )


@dataclass
class _ArmAccumulator:
    name: str
    code_lengths: list[float]
    correct_bits: list[int]
    byte_ranks: list[list[int]]
    joint_ranks: list[int]
    map_exact_keys: int = 0
    top_k_hits: int = 0
    independently_verified_hits: int = 0
    verified_true_key_hits: int = 0


def _new_accumulator(name: str) -> _ArmAccumulator:
    return _ArmAccumulator(name, [], [], [], [])


def score_arms(
    arm_logits: Mapping[str, np.ndarray],
    holdout: Sequence[LabeledExample],
    decoy_panels: Sequence[Sequence[bytes]],
    beam_panels: Mapping[str, Sequence[Sequence[bytes]]],
    *,
    top_k: int,
) -> dict[str, dict[str, object]]:
    expected = {"quotient", "raw", "public_prior"}
    if set(arm_logits) != expected:
        raise FFQScreenError("score arm panel differs")
    if (
        len(decoy_panels) != len(holdout)
        or set(beam_panels) != {"quotient", "raw"}
        or any(len(beam_panels[arm]) != len(holdout) for arm in beam_panels)
    ):
        raise FFQScreenError("frozen candidate panel dimensions differ")
    labels = _labels(holdout)
    accumulators = {name: _new_accumulator(name) for name in sorted(expected)}
    for name, logits in arm_logits.items():
        if logits.shape != labels.shape or not np.isfinite(logits).all():
            raise FFQScreenError(f"{name} score logits differ")
        nll = _nll_bits(logits, labels)
        accumulators[name].code_lengths.extend(float(value) for value in nll)

    for target_index, row in enumerate(holdout):
        decoys = decoy_panels[target_index]
        if len(decoys) != JOINT_DECOYS or row.key in decoys:
            raise FFQScreenError(
                "revealed truth collides with the pre-label public decoy panel"
            )
        for name, logits_panel in arm_logits.items():
            logits = logits_panel[target_index]
            accumulator = accumulators[name]
            predicted = (logits >= 0.0).astype(np.uint8)
            accumulator.correct_bits.append(
                int(np.sum(predicted == labels[target_index]))
            )
            accumulator.byte_ranks.append(_byte_ranks(logits, row.key, row.public))
            accumulator.joint_ranks.append(
                _truth_rank(logits, row.public, row.key, decoys)
            )
            if name == "public_prior":
                continue
            map_key = bits_to_key(predicted)
            if map_key == row.key:
                accumulator.map_exact_keys += 1
            verified_candidates: set[bytes] = set()
            if _verified(row.public, map_key):
                verified_candidates.add(map_key)
            beam = beam_panels[name][target_index]
            if len(beam) != top_k:
                raise FFQScreenError("frozen beam width differs")
            if row.key in beam:
                accumulator.top_k_hits += 1
            for candidate in beam:
                if candidate not in verified_candidates and _verified(
                    row.public, candidate
                ):
                    verified_candidates.add(candidate)
            accumulator.independently_verified_hits += int(bool(verified_candidates))
            accumulator.verified_true_key_hits += int(row.key in verified_candidates)

    result: dict[str, dict[str, object]] = {}
    fold_size = len(holdout) // HOLDOUT_FOLDS
    for name, accumulator in accumulators.items():
        code_lengths = np.asarray(accumulator.code_lengths, dtype=np.float64)
        compressions = KEY_BITS - code_lengths
        byte_gains = [
            math.log2(256.0 / rank)
            for ranks in accumulator.byte_ranks
            for rank in ranks
        ]
        joint_gains = [
            math.log2((JOINT_DECOYS + 1.0) / rank) for rank in accumulator.joint_ranks
        ]
        public_joint_ranks = accumulators["public_prior"].joint_ranks
        joint_gains_over_public = [
            math.log2(public_rank / rank)
            for public_rank, rank in zip(
                public_joint_ranks, accumulator.joint_ranks, strict=True
            )
        ]
        folds: list[dict[str, object]] = []
        for fold in range(HOLDOUT_FOLDS):
            start = fold * fold_size
            stop = start + fold_size
            local_byte_ranks = [
                rank for ranks in accumulator.byte_ranks[start:stop] for rank in ranks
            ]
            folds.append(
                {
                    "fold": fold,
                    "targets": fold_size,
                    "mean_compression_bits_per_key": float(
                        compressions[start:stop].mean()
                    ),
                    "mean_byte_log_rank_gain_bits": float(
                        np.mean([math.log2(256.0 / rank) for rank in local_byte_ranks])
                    ),
                    "mean_joint_log_rank_gain_bits": float(
                        np.mean(joint_gains[start:stop])
                    ),
                    "mean_joint_gain_over_public_order_bits": float(
                        np.mean(joint_gains_over_public[start:stop])
                    ),
                }
            )
        result[name] = {
            "name": name,
            "targets": len(holdout),
            "mean_code_length_bits": float(code_lengths.mean()),
            "mean_compression_bits_per_key": float(compressions.mean()),
            "median_compression_bits_per_key": float(np.median(compressions)),
            "mean_correct_bits": float(np.mean(accumulator.correct_bits)),
            "minimum_correct_bits": int(min(accumulator.correct_bits)),
            "maximum_correct_bits": int(max(accumulator.correct_bits)),
            "mean_byte_log_rank_gain_bits": float(np.mean(byte_gains)),
            "geometric_byte_rank": float(
                2.0
                ** np.mean(
                    np.log2(np.asarray(accumulator.byte_ranks, dtype=np.float64))
                )
            ),
            "rank1_bytes": int(
                sum(rank == 1 for ranks in accumulator.byte_ranks for rank in ranks)
            ),
            "mean_joint_log_rank_gain_bits": float(np.mean(joint_gains)),
            "mean_joint_gain_over_public_order_bits": float(
                np.mean(joint_gains_over_public)
            ),
            "geometric_joint_truth_rank": float(
                2.0
                ** np.mean(
                    np.log2(np.asarray(accumulator.joint_ranks, dtype=np.float64))
                )
            ),
            "minimum_joint_truth_rank": int(min(accumulator.joint_ranks)),
            "maximum_joint_truth_rank": int(max(accumulator.joint_ranks)),
            "joint_rank1_targets": int(
                sum(rank == 1 for rank in accumulator.joint_ranks)
            ),
            "joint_decoys_per_target": JOINT_DECOYS,
            "map_exact_keys": accumulator.map_exact_keys,
            "top_k": top_k if name != "public_prior" else 0,
            "top_k_hits": accumulator.top_k_hits,
            "independently_verified_hits": accumulator.independently_verified_hits,
            "verified_true_key_hits": accumulator.verified_true_key_hits,
            "folds": folds,
        }
    return result


def _public_panel_sha256(rows: Sequence[LabeledExample]) -> str:
    return _sha256(_canonical_bytes([row.public.describe() for row in rows]))


def _label_panel_sha256(rows: Sequence[LabeledExample]) -> str:
    return _sha256(b"".join(row.key for row in rows))


def _metric_float(score: Mapping[str, object], key: str) -> float:
    value = score.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FFQScreenError(f"metric {key} is not numeric")
    result = float(value)
    if not math.isfinite(result):
        raise FFQScreenError(f"metric {key} is not finite")
    return result


def _metric_int(score: Mapping[str, object], key: str) -> int:
    value = score.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise FFQScreenError(f"metric {key} is not integral")
    return value


def _folds(score: Mapping[str, object]) -> list[Mapping[str, object]]:
    value = score.get("folds")
    if not isinstance(value, list) or any(
        not isinstance(row, Mapping) for row in value
    ):
        raise FFQScreenError("fold metrics differ")
    return value


def _arm_gate(
    score: Mapping[str, object], prior: Mapping[str, object]
) -> dict[str, object]:
    compression = _metric_float(score, "mean_compression_bits_per_key")
    prior_compression = _metric_float(prior, "mean_compression_bits_per_key")
    byte_margin = _metric_float(score, "mean_byte_log_rank_gain_bits") - _metric_float(
        prior, "mean_byte_log_rank_gain_bits"
    )
    joint_margin = _metric_float(score, "mean_joint_gain_over_public_order_bits")
    positive_folds = sum(
        _metric_float(row, "mean_compression_bits_per_key") > 0.0
        for row in _folds(score)
    )
    exact = _metric_int(score, "verified_true_key_hits") > 0
    informative = exact or (
        compression - prior_compression >= 0.5
        and positive_folds >= 3
        and byte_margin >= 0.10
        and joint_margin >= 0.5
    )
    return {
        "passed": informative,
        "exact_verified": exact,
        "compression_minus_prior_bits_per_key": compression - prior_compression,
        "positive_compression_folds": positive_folds,
        "byte_log_rank_gain_minus_public_tie_order_bits": byte_margin,
        "joint_log_rank_gain_minus_public_tie_order_bits": joint_margin,
    }


def _scientific_payload(result: Mapping[str, object]) -> dict[str, object]:
    excluded = {"recorded_at", "completed_at", "resources", "source", "reproducibility"}
    return {key: value for key, value in result.items() if key not in excluded}


def run(*, smoke: bool) -> dict[str, object]:
    recorded_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    wall_start = time.monotonic()
    cpu_start = time.process_time()
    train_count = 16 if smoke else SCIENCE_TRAIN
    calibration_count = 8 if smoke else SCIENCE_CALIBRATION
    holdout_count = 8 if smoke else SCIENCE_HOLDOUT
    top_k = 16 if smoke else SCIENCE_TOP_K

    train, calibration, holdout = build_corpus(
        train_count, calibration_count, holdout_count
    )
    _progress(
        f"{'smoke' if smoke else 'science'} uniform corpus ready; "
        f"train={train_count} calibration={calibration_count} holdout={holdout_count}"
    )
    train_labels = _signed_labels(train)
    calibration_labels = _labels(calibration)
    public_panels = {
        "train": [row.public for row in train],
        "calibration": [row.public for row in calibration],
        "holdout": [row.public for row in holdout],
    }

    models: dict[str, RidgeModel] = {}
    alphas: dict[str, float] = {}
    calibration_grids: dict[str, list[dict[str, float]]] = {}
    holdout_logits: dict[str, np.ndarray] = {}
    feature_hashes: dict[str, dict[str, str]] = {}
    arm_wall_seconds: dict[str, float] = {}
    for arm in ("quotient", "raw"):
        arm_started = time.monotonic()
        _progress(f"{arm} fixed feature extraction and Ridge fit started")
        train_features = sketch_public_views(public_panels["train"], arm)
        calibration_features = sketch_public_views(public_panels["calibration"], arm)
        holdout_features = sketch_public_views(public_panels["holdout"], arm)
        feature_hashes[arm] = {
            "train": _array_sha256(train_features),
            "calibration": _array_sha256(calibration_features),
            "holdout": _array_sha256(holdout_features),
        }
        model = fit_ridge(arm, train_features, train_labels)
        calibration_logits = predict_logits(model, calibration_features)
        alpha, grid = choose_alpha(calibration_logits, calibration_labels)
        frozen_logits = predict_logits(model, holdout_features)
        models[arm] = model
        alphas[arm] = alpha
        calibration_grids[arm] = grid
        holdout_logits[arm] = frozen_logits
        arm_wall_seconds[arm] = time.monotonic() - arm_started
        _progress(
            f"{arm} public-only holdout logits ready; alpha={alpha:g}; "
            f"model={model.model_sha256}"
        )
        del train_features, calibration_features, holdout_features

    scaled = {
        "quotient": alphas["quotient"] * holdout_logits["quotient"],
        "raw": alphas["raw"] * holdout_logits["raw"],
    }
    decoy_panels, beam_panels, candidate_freeze = freeze_candidate_panels(
        public_panels["holdout"], scaled, top_k=top_k
    )
    # No holdout label is touched by scoring until both public-only fields,
    # their exact models, the public decoys and both factorized beams are bound.
    logit_freeze = {
        "countsketch_sha256": COUNT_SKETCH_SHA256,
        "feature_manifest_sha256": FEATURE_MANIFEST_SHA256,
        "quotient_model_sha256": models["quotient"].model_sha256,
        "raw_model_sha256": models["raw"].model_sha256,
        "quotient_holdout_logits_sha256": _array_sha256(holdout_logits["quotient"]),
        "raw_holdout_logits_sha256": _array_sha256(holdout_logits["raw"]),
        "holdout_public_panel_sha256": _public_panel_sha256(holdout),
        "candidate_freeze": candidate_freeze,
    }
    logit_freeze_sha256 = _sha256(_canonical_bytes(logit_freeze))
    _progress(f"both holdout fields frozen; logit_freeze={logit_freeze_sha256}")

    scored_logits = {
        **scaled,
        "public_prior": np.zeros_like(holdout_logits["quotient"]),
    }
    scores = score_arms(
        scored_logits,
        holdout,
        decoy_panels,
        beam_panels,
        top_k=top_k,
    )
    quotient_score = scores["quotient"]
    raw_score = scores["raw"]
    prior_score = scores["public_prior"]
    quotient_gate = _arm_gate(quotient_score, prior_score)
    raw_gate = _arm_gate(raw_score, prior_score)
    quotient_minus_raw_compression = _metric_float(
        quotient_score, "mean_compression_bits_per_key"
    ) - _metric_float(raw_score, "mean_compression_bits_per_key")
    quotient_vs_raw_folds = sum(
        _metric_float(qrow, "mean_compression_bits_per_key")
        > _metric_float(rrow, "mean_compression_bits_per_key")
        for qrow, rrow in zip(_folds(quotient_score), _folds(raw_score), strict=True)
    )
    quotient_byte_better = _metric_float(
        quotient_score, "mean_byte_log_rank_gain_bits"
    ) > _metric_float(raw_score, "mean_byte_log_rank_gain_bits")
    quotient_joint_better = _metric_float(
        quotient_score, "mean_joint_log_rank_gain_bits"
    ) > _metric_float(raw_score, "mean_joint_log_rank_gain_bits")
    ffq_passed = bool(quotient_gate["passed"]) and (
        bool(quotient_gate["exact_verified"])
        or (
            quotient_minus_raw_compression >= 0.5
            and quotient_vs_raw_folds >= 3
            and quotient_byte_better
            and quotient_joint_better
        )
    )
    quotient_exact = bool(quotient_gate["exact_verified"])
    raw_exact = bool(raw_gate["exact_verified"])
    if smoke:
        classification = "SMOKE_ONLY"
    elif quotient_exact:
        classification = "FFQ_ARX_EXACT_OR_TOP256_RECOVERY"
    elif raw_exact:
        classification = "RAW_PUBLIC_EXACT_OR_TOP256_RECOVERY"
    elif ffq_passed:
        classification = "FFQ_ARX_BLIND_SIGNAL"
    elif bool(raw_gate["passed"]):
        classification = "RAW_PUBLIC_INVERSE_SIGNAL"
    else:
        classification = "NO_FFQ_ARX_SIGNAL"
    _progress(f"post-freeze scoring complete; classification={classification}")

    result: dict[str, object] = {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": classification,
        "scope": "SMOKE_NON_SCIENCE" if smoke else "BUILD_FULL256_PUBLIC_FFQ",
        "hypothesis": (
            "exactly cancelling the shared key-lane feed-forward translation "
            "across eight public Full20 blocks exposes a flat transferable key field"
        ),
        "recorded_at": recorded_at,
        "completed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mechanism": {
            "blocks": BLOCKS,
            "rounds": ROUNDS,
            "unknown_key_bits": KEY_BITS,
            "quotient_public_lanes": "W[b,lane]=Y[b,lane]-X[b,lane] mod 2^32",
            "quotient_key_lanes": "W[0,lane]=0; W[b,lane]=Y[b,lane]-Y[0,lane] mod 2^32",
            "raw_control": "unchanged eight-block output words Y",
            "feature_order": [
                "4096 block-major/lane-major/little-bit signs",
                "3968 adjacent-bit sign products",
                "16384 rotation-major sign products at r=7,8,12,16",
                "3584 adjacent-block same-lane/same-bit sign products",
                "352 counter-then-nonce little-bit signs",
            ],
            "feature_count": FEATURE_COUNT,
            "feature_manifest_schema": "o1-256-ffq-arx-feature-manifest-v1",
            "feature_manifest_rows": FEATURE_COUNT,
            "feature_manifest_sha256": FEATURE_MANIFEST_SHA256,
            "feature_components": {
                "bit_signs": BIT_SIGN_FEATURES,
                "adjacent_bit_products": ADJACENT_BIT_FEATURES,
                "rotation_products": ROTATION_PRODUCT_FEATURES,
                "adjacent_block_products": CROSS_BLOCK_FEATURES,
                "counter_nonce_signs": PUBLIC_BIT_FEATURES,
            },
            "countsketch_dimension": SKETCH_DIMENSION,
            "countsketch_normalization": "none; canonical signed CountSketch sum",
            "countsketch_sha256": COUNT_SKETCH_SHA256,
            "same_bucket_and_sign_per_manifest_row_in_both_arms": True,
            "ridge_lambda": RIDGE_LAMBDA,
            "alpha_grid": list(ALPHAS),
            "deployment_input_type": "PublicTargetView-only",
            "target_key_or_trace_fields_in_encoder": 0,
        },
        "dataset": {
            "key_distribution": "uniform SHAKE256-derived 256-bit keys in every split",
            "train": train_count,
            "calibration": calibration_count,
            "holdout": holdout_count,
            "holdout_folds": HOLDOUT_FOLDS,
            "train_public_sha256": _public_panel_sha256(train),
            "calibration_public_sha256": _public_panel_sha256(calibration),
            "holdout_public_sha256": _public_panel_sha256(holdout),
            "holdout_label_sha256_post_freeze": _label_panel_sha256(holdout),
        },
        "fit": {
            "target_encoding": "signed key bits in {-1,+1}",
            "intercept": "unregularized coordinate mean",
            "ridge_regularization": RIDGE_LAMBDA,
            "matched_mapping_panels_and_linear_algebra": True,
            "quotient_model_sha256": models["quotient"].model_sha256,
            "raw_model_sha256": models["raw"].model_sha256,
            "quotient_alpha": alphas["quotient"],
            "raw_alpha": alphas["raw"],
            "quotient_calibration_grid": calibration_grids["quotient"],
            "raw_calibration_grid": calibration_grids["raw"],
            "feature_matrix_sha256": feature_hashes,
        },
        "invariants": {
            "logit_freeze": logit_freeze,
            "logit_freeze_sha256": logit_freeze_sha256,
            "truth_scored_after_both_holdout_fields_froze": True,
            "decoy_and_beam_panels_frozen_before_holdout_labels": True,
            "revealed_truth_absent_from_every_frozen_decoy_panel": True,
            "calibration_only_selected_nonnegative_scale": True,
            "quotient_and_raw_work_matched": True,
            "all_features_attacker_public": True,
        },
        "metrics": {
            "quotient": quotient_score,
            "raw": raw_score,
            "public_prior": prior_score,
            "quotient_gate": quotient_gate,
            "raw_gate": raw_gate,
            "quotient_minus_raw_compression_bits_per_key": quotient_minus_raw_compression,
            "positive_quotient_vs_raw_compression_margin_folds": quotient_vs_raw_folds,
            "quotient_byte_gain_better_than_raw": quotient_byte_better,
            "quotient_joint_gain_better_than_raw": quotient_joint_better,
            "ffq_attribution_gate_passed": ffq_passed,
            "recovered_key_bits_claimed": 256 if (quotient_exact or raw_exact) else 0,
            "exact_key_recovery_claimed": quotient_exact or raw_exact,
        },
        "promotion_contract": {
            "arm_exact_alternative": (
                "publicly enumerated MAP or factorized top-256 candidate independently "
                "verifies and equals post-freeze truth"
            ),
            "minimum_compression_minus_256_bit_prior": 0.5,
            "minimum_positive_compression_folds_of_four": 3,
            "minimum_byte_gain_minus_public_tie_order_bits": 0.10,
            "minimum_joint_gain_minus_public_tie_order_bits": 0.5,
            "ffq_minimum_compression_margin_over_raw": 0.5,
            "ffq_minimum_positive_margin_folds_of_four": 3,
            "ffq_requires_better_byte_and_joint_gain_than_raw": True,
        },
        "claim_boundary": {
            "all_256_key_bits_unknown_at_deployment": True,
            "deployment_uses_only_counter_nonce_output": True,
            "build_only": True,
            "fresh_target_claimed": False,
            "page_burns": 0,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "mps_or_gpu": False,
            "no_hyperparameter_sweep_after_null": True,
        },
        "resources": {
            "wall_seconds": time.monotonic() - wall_start,
            "cpu_seconds": time.process_time() - cpu_start,
            "peak_rss_bytes": _rss_bytes(),
            "arm_wall_seconds": arm_wall_seconds,
            "maximum_concurrent_fit_arms": 1,
            "gpu_or_mps": False,
        },
        "source": {
            "screen_path": str(Path(__file__).resolve().relative_to(ROOT)),
            "screen_sha256": _sha256_file(Path(__file__).resolve()),
            "chacha_trace_sha256": _sha256_file(SRC / "o1_crypto_lab/chacha_trace.py"),
            "living_inverse_sha256": _sha256_file(
                SRC / "o1_crypto_lab/living_inverse.py"
            ),
        },
    }
    scientific_sha = _sha256(_canonical_bytes(_scientific_payload(result)))
    result["reproducibility"] = {
        "canonical_json": "ASCII UTF-8; sorted keys; compact separators; no NaN",
        "scientific_payload_sha256": scientific_sha,
        "dynamic_timestamps_resources_and_source_hashes_excluded": True,
    }
    if _sha256(_canonical_bytes(_scientific_payload(result))) != scientific_sha:
        raise FFQScreenError("scientific payload hash differs")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--smoke",
        action="store_true",
        help="run a tiny explicitly non-scientific lifecycle smoke",
    )
    arguments = parser.parse_args()
    sys.stdout.buffer.write(_canonical_bytes(run(smoke=arguments.smoke)) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
