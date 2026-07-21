#!/usr/bin/env python3
"""One-shot Full256 parent-criticality Walsh lock-in screen.

This is not a rescue sweep of O1C-0058.  O1C-0058 measured 256 local
one-bit derivatives around one selected complete decoy.  This screen instead
queries the unchanged O1C-0057 prefix-eight scorer on one complete affine
``F2^12`` codebook and correlates its 4,096 global responses with 256 exactly
balanced, pairwise-orthogonal carriers.  The resulting 256-register field is a
bounded O1 bit-vault state with no local-neighbour or smoothness assumption.

BUILD is a four-target direction gate.  Only a passing BUILD gate authorizes
four CAL targets and the fixed non-negative alpha grid.  Only a non-zero
primary alpha authorizes four sealed HOLDOUT targets.  Both holdout logit
fields, independent public decoys, MAP keys and factorized top-256 beams freeze
before a holdout label can be read.  Every enumerated MAP/top-256 candidate is
then checked against all eight public Full20 blocks.  ``--self-test`` is
deterministic lifecycle and algebra validation only; it performs no sensor run
and cannot support a scientific claim.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import math
import os
import resource
import struct
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Mapping, Sequence, cast

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from o1_crypto_lab.cadical_sensor import build_native_sensor  # noqa: E402
from o1_crypto_lab.chacha_trace import (  # noqa: E402
    UINT32_MASK,
    chacha20_blocks,
)
from o1_crypto_lab.living_inverse import (  # noqa: E402
    PublicTargetView,
    bits_to_key,
    key_bits,
)
from o1_crypto_lab.o1c43_parent_criticality_rank_run import (  # noqa: E402
    CADICAL_HEADER_SHA256,
    CADICAL_LIBRARY_SHA256,
)
from o1_crypto_lab.o1c57_multiblock_parent_criticality_rank_run import (  # noqa: E402
    _extract_field,
    _prefix_sums,
    _score_runtime,
    _slice_public_blocks,
    _standardize_scalar_decoys,
)
from o1_crypto_lab.proof_parent_criticality import FEATURE_NAMES  # noqa: E402
from o1_crypto_lab.relation_candidate_rank import array_sha256  # noqa: E402


ATTEMPT_ID: Final = "SCRATCH-PARENT-CRITICALITY-WALSH-LOCKIN-A"
SCHEMA: Final = "o1-256-parent-criticality-walsh-lockin-screen-v1"
SELF_TEST_SCHEMA: Final = "o1-256-parent-criticality-walsh-lockin-self-test-v1"
BLOCKS: Final = 8
ROUNDS: Final = 20
KEY_BITS: Final = 256
CODE_DIMENSION: Final = 12
CODEBOOK_SIZE: Final = 1 << CODE_DIMENSION
TOP_K: Final = 256
JOINT_DECOYS: Final = 4096
TARGETS_PER_SPLIT: Final = 4
MIN_AGGREGATE_SAMPLE_STD: Final = 1.0e-12
ARMS: Final = ("primary", "key_rotated")
ALPHAS: Final = (
    0.0,
    1.0 / 64.0,
    1.0 / 32.0,
    1.0 / 16.0,
    1.0 / 8.0,
    1.0 / 4.0,
    1.0 / 2.0,
    1.0,
)
DATA_DOMAIN: Final = b"O1-256-PARENT-CRITICALITY-WALSH-LOCKIN-A-V1"
READER_SHA256: Final = (
    "c4149a4695b13efac42268162f8381956c9616f24f25741abbce8d46be6f4d30"
)

SOURCE_PATHS: Final[dict[str, str]] = {
    "o1c57_config": "configs/o1c57_multiblock_parent_criticality_rank_v1.json",
    "template": "runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1/artifacts/cnf/full256_chacha20.cnf",
    "semantic_map": "runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1/artifacts/cnf/full256_chacha20.map.json",
    "sensor_source": "native/cadical_pair_sensor.cpp",
    "tracer_header": "native/cadical_tracer_3_0_0.hpp",
    "parent_criticality_source": "src/o1_crypto_lab/proof_parent_criticality.py",
    "o1c43_runner": "src/o1_crypto_lab/o1c43_parent_criticality_rank_run.py",
    "o1c57_runner": "src/o1_crypto_lab/o1c57_multiblock_parent_criticality_rank_run.py",
    "o1c43_result": "research/O1C0043_PARENT_CRITICALITY_RANK_RESULT_20260718.json",
    "chacha_trace": "src/o1_crypto_lab/chacha_trace.py",
    "living_inverse": "src/o1_crypto_lab/living_inverse.py",
}
EXPECTED_SOURCE_SHA256: Final[dict[str, str]] = {
    "o1c57_config": "34bc4f02ed412e3ee9e45929a22096ee73e28b0aedbca8f7f1743303b646078e",
    "template": "c293d36cab270b28ab2e89c073227fd50b75a6b357b9994d27c3acf7c01a0d52",
    "semantic_map": "7f7438a6277086787ff2cf9b6d7468367b4edd82a65b9cfc4f9249f7ecda3318",
    "sensor_source": "67c094e069e8884e4761f82d2d797b594ef326a6ddcf0243dacd8019ae235669",
    "tracer_header": "36e1983eb865800aec1c042c4df4abfbcbc8ced3c82e2bf4baad340639c887fe",
    "parent_criticality_source": "e142e0aceb621a87345baad801a456b7d3451613d98308e937f2c990dd1db056",
    "o1c43_runner": "545c452b2e6a9bde04d5c32c82a43c9e1b881b6dc19c279186c2e1d55137c0b5",
    "o1c57_runner": "487c6b86fdd0e1ccc6f859725957668c53898d7c611892f9398ed756cef43df1",
    "o1c43_result": "4e1910e564f913959051078d96ac3d6e165cd3739355a3b41e274c643cec9568",
    "chacha_trace": "58b8272f2cdd6665291158cecc2456258d3cb58f2ab3970d1c4c38e749473b01",
    "living_inverse": "16c22a9776b693c40e0d6c3a3196c73c7a4c15913bde0bdb14e8d9fc4dbe127e",
}


class WalshLockinError(RuntimeError):
    """A source, public boundary, field, freeze, metric, or output differs."""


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
        raise WalshLockinError("value is not canonical finite ASCII JSON") from exc


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256(path.read_bytes())


def _array_sha256(array: np.ndarray) -> str:
    value = np.asarray(array)
    header = _canonical_bytes({"dtype": value.dtype.str, "shape": list(value.shape)})
    return _sha256(header + b"\0" + np.ascontiguousarray(value).tobytes())


def _rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _read_json(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WalshLockinError(f"cannot read JSON source {path}") from exc
    if not isinstance(value, dict):
        raise WalshLockinError(f"JSON source is not an object: {path}")
    return cast(dict[str, object], value)


def _mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise WalshLockinError(f"{label} is not a mapping")
    return cast(Mapping[str, object], value)


def _source_contract() -> tuple[dict[str, Path], dict[str, str]]:
    if set(SOURCE_PATHS) != set(EXPECTED_SOURCE_SHA256):
        raise WalshLockinError("source fingerprint names differ")
    paths: dict[str, Path] = {}
    observed: dict[str, str] = {}
    for name, relative in SOURCE_PATHS.items():
        path = (ROOT / relative).resolve(strict=True)
        if not path.is_relative_to(ROOT):
            raise WalshLockinError(f"source escapes lab: {name}")
        digest = _sha256_file(path)
        if digest != EXPECTED_SOURCE_SHA256[name]:
            raise WalshLockinError(f"frozen source hash differs: {name}")
        paths[name] = path
        observed[name] = digest
    return paths, observed


def _load_reader(paths: Mapping[str, Path]) -> np.ndarray:
    result = _read_json(paths["o1c43_result"])
    metrics = _mapping(result.get("metrics"), "O1C-0043 metrics")
    reader_row = _mapping(result.get("reader"), "O1C-0043 reader")
    if (
        result.get("classification") != "CONSUMED_PARENT_CRITICALITY_RANK_SIGNAL"
        or metrics.get("development_gate_pass") is not True
        or metrics.get("consumed_repeat_pass") is not True
        or reader_row.get("feature_names") != list(FEATURE_NAMES)
        or reader_row.get("weights_sha256") != READER_SHA256
    ):
        raise WalshLockinError("frozen O1C-0043 reader prerequisite differs")
    reader = np.asarray(reader_row.get("weights_l2"), dtype=np.float64)
    if (
        reader.shape != (len(FEATURE_NAMES),)
        or not np.isfinite(reader).all()
        or array_sha256(reader, "<f8") != READER_SHA256
    ):
        raise WalshLockinError("frozen O1C-0043 reader bytes differ")
    return reader


@dataclass
class SealedTarget:
    """A deterministic target whose label has a one-way logical reveal gate."""

    target_id: str
    public: PublicTargetView
    commitment_sha256: str
    _sealed_key: bytes
    _phase: str = "SEALED"
    _label_reads: int = 0

    @property
    def phase(self) -> str:
        return self._phase

    @property
    def label_reads(self) -> int:
        return self._label_reads

    def reveal(self, freeze_sha256: str) -> bytes:
        if (
            self._phase != "SEALED"
            or self._label_reads != 0
            or not isinstance(freeze_sha256, str)
            or len(freeze_sha256) != 64
        ):
            raise WalshLockinError("target reveal boundary differs")
        commitment = _sha256(
            DATA_DOMAIN
            + b"\0TARGET-SEAL\0"
            + self._sealed_key
            + bytes.fromhex(self.public.digest())
        )
        if commitment != self.commitment_sha256:
            raise WalshLockinError("target commitment differs")
        if (
            chacha20_blocks(
                self._sealed_key,
                self.public.counter_schedule[0],
                self.public.nonce,
                BLOCKS,
            )
            != self.public.output_blocks
        ):
            raise WalshLockinError("revealed target fails public Full20 relation")
        self._label_reads = 1
        self._phase = "REVEALED"
        return self._sealed_key


def _target(split: str, index: int) -> SealedTarget:
    if split not in {"build", "calibration", "holdout", "self-test"}:
        raise WalshLockinError("target split differs")
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise WalshLockinError("target index differs")
    material = hashlib.shake_256(
        DATA_DOMAIN
        + b"\0CORPUS\0"
        + split.encode("ascii")
        + b"\0"
        + struct.pack("<Q", index)
    ).digest(48)
    key = material[:32]
    counter = int.from_bytes(material[32:36], "little") % (UINT32_MASK - BLOCKS + 2)
    nonce = material[36:48]
    public = PublicTargetView(
        counter_schedule=tuple(counter + offset for offset in range(BLOCKS)),
        nonce=nonce,
        output_blocks=chacha20_blocks(key, counter, nonce, BLOCKS),
        rounds=ROUNDS,
    )
    public.validate()
    commitment = _sha256(
        DATA_DOMAIN + b"\0TARGET-SEAL\0" + key + bytes.fromhex(public.digest())
    )
    return SealedTarget(
        target_id=f"{split}-{index:04d}",
        public=public,
        commitment_sha256=commitment,
        _sealed_key=key,
    )


@dataclass(frozen=True)
class AffineCodebook:
    keys: tuple[bytes, ...]
    signs: np.ndarray
    columns: tuple[int, ...]
    offset: bytes
    description: Mapping[str, object]


def _column_order(seed: bytes, value: int, domain: bytes) -> bytes:
    return hashlib.sha256(seed + domain + struct.pack("<H", value)).digest()


def _affine_codebook(public: PublicTargetView) -> AffineCodebook:
    """Create 4,096 unique keys with exact Walsh carriers for all 256 bits."""

    public.validate()
    if public.block_count != BLOCKS or public.rounds != ROUNDS:
        raise WalshLockinError("codebook public view differs")
    seed = hashlib.shake_256(
        DATA_DOMAIN + b"\0AFFINE-CODEBOOK\0" + bytes.fromhex(public.digest())
    ).digest(64)
    bases = [1 << bit for bit in range(CODE_DIMENSION)]
    remaining = [value for value in range(1, CODEBOOK_SIZE) if value not in bases]
    remaining.sort(key=lambda value: _column_order(seed, value, b"\0SELECT\0"))
    selected = bases + remaining[: KEY_BITS - len(bases)]
    selected.sort(key=lambda value: _column_order(seed, value, b"\0POSITION\0"))
    columns = tuple(selected)
    if (
        len(columns) != KEY_BITS
        or len(set(columns)) != KEY_BITS
        or any(not 1 <= value < CODEBOOK_SIZE for value in columns)
        or not set(bases).issubset(columns)
    ):
        raise WalshLockinError("affine generator columns differ")
    offset = hashlib.shake_256(seed + b"\0OFFSET\0").digest(32)
    offset_bits = np.unpackbits(
        np.frombuffer(offset, dtype=np.uint8), bitorder="little"
    ).astype(np.uint8)
    rows = np.arange(CODEBOOK_SIZE, dtype=np.uint16)[:, None]
    column_array = np.asarray(columns, dtype=np.uint16)[None, :]
    parity_lut = np.asarray(
        [value.bit_count() & 1 for value in range(CODEBOOK_SIZE)], dtype=np.uint8
    )
    bits = np.bitwise_xor(parity_lut[np.bitwise_and(rows, column_array)], offset_bits)
    packed = np.packbits(bits, axis=1, bitorder="little")
    keys = tuple(packed[index].tobytes() for index in range(CODEBOOK_SIZE))
    signs = np.ascontiguousarray(1.0 - 2.0 * bits.astype(np.float64))
    if (
        packed.shape != (CODEBOOK_SIZE, 32)
        or signs.shape != (CODEBOOK_SIZE, KEY_BITS)
        or len(keys) != CODEBOOK_SIZE
        or len(set(keys)) != CODEBOOK_SIZE
        or np.any(np.sum(signs, axis=0, dtype=np.float64) != 0.0)
    ):
        raise WalshLockinError("affine codebook balance or uniqueness differs")
    keys_sha = _sha256(b"".join(keys))
    column_payload = b"".join(struct.pack("<H", value) for value in columns)
    description: dict[str, object] = {
        "schema": "o1-256-affine-walsh-codebook-v1",
        "dimension": CODE_DIMENSION,
        "candidate_count": CODEBOOK_SIZE,
        "key_coordinates": KEY_BITS,
        "columns_distinct_nonzero": True,
        "full_row_rank_witness": bases,
        "all_coordinates_exactly_balanced": True,
        "all_coordinate_carriers_pairwise_orthogonal": True,
        "columns_sha256": _sha256(column_payload),
        "offset_sha256": _sha256(offset),
        "ordered_keys_sha256": keys_sha,
        "public_view_sha256": public.digest(),
    }
    description["codebook_sha256"] = _sha256(_canonical_bytes(description))
    return AffineCodebook(keys, signs, columns, offset, description)


def _walsh_state(
    scores: np.ndarray, signs: np.ndarray
) -> tuple[np.ndarray, float, float]:
    values = np.asarray(scores, dtype=np.float64)
    carriers = np.asarray(signs, dtype=np.float64)
    if (
        values.shape != (CODEBOOK_SIZE,)
        or carriers.shape != (CODEBOOK_SIZE, KEY_BITS)
        or not np.isfinite(values).all()
        or not np.isfinite(carriers).all()
    ):
        raise WalshLockinError("Walsh state input differs")
    standardized, mean, std = _standardize_scalar_decoys(values)
    if std <= MIN_AGGREGATE_SAMPLE_STD:
        raise WalshLockinError("aggregate score sample standard deviation is too small")
    state = np.asarray(
        np.sum(carriers * standardized[:, None], axis=0, dtype=np.float64)
        / math.sqrt(CODEBOOK_SIZE),
        dtype=np.float64,
    )
    if state.shape != (KEY_BITS,) or not np.isfinite(state).all():
        raise WalshLockinError("Walsh state differs")
    return state, mean, std


@dataclass(frozen=True)
class PublicFieldResult:
    states: Mapping[str, np.ndarray]
    freeze: Mapping[str, object]
    freeze_sha256: str


def _score_public_target(
    *,
    target_id: str,
    public: PublicTargetView,
    sensor: Path,
    paths: Mapping[str, Path],
    reader: np.ndarray,
    workspace: Path,
) -> PublicFieldResult:
    """Build the field from public data only; this function cannot accept a key."""

    public.validate()
    if public.block_count != BLOCKS or public.rounds != ROUNDS:
        raise WalshLockinError("public score target differs")
    codebook = _affine_codebook(public)
    blocks = _slice_public_blocks(public)
    block_z = {arm: np.empty((BLOCKS, CODEBOOK_SIZE), dtype=np.float64) for arm in ARMS}
    natural_field_sha256: list[str] = []
    instance_sha256: list[str] = []
    block_score_sha256: dict[str, list[str]] = {arm: [] for arm in ARMS}
    for block_index, block_public in enumerate(blocks):
        block_id = f"{target_id}-block-{block_index:02d}"
        natural, instance_sha = _extract_field(
            sensor=sensor,
            template=paths["template"],
            semantic_map=paths["semantic_map"],
            public=block_public,
            workspace=workspace,
            target_id=block_id,
            horizon=16,
            seed=0,
            capacity=8192,
        )
        runtime = _score_runtime(
            natural=natural,
            public=block_public,
            semantic_map=paths["semantic_map"],
            keys=codebook.keys,
            reader=reader,
        )
        scores = cast(Mapping[str, np.ndarray], runtime["scores"])
        if not set(ARMS).issubset(scores):
            raise WalshLockinError("O1C-0057 score arms differ")
        for arm in ARMS:
            raw = np.asarray(scores[arm], dtype=np.float64)
            if raw.shape != (CODEBOOK_SIZE,) or not np.isfinite(raw).all():
                raise WalshLockinError("O1C-0057 block score differs")
            standardized, _mean, _std = _standardize_scalar_decoys(raw)
            block_z[arm][block_index] = standardized
            block_score_sha256[arm].append(_array_sha256(raw))
        natural_field_sha256.append(_sha256(natural.to_bytes()))
        instance_sha256.append(instance_sha)
        cnf_path = workspace / f"{block_id}.cnf"
        cnf_path.unlink(missing_ok=True)
        _progress(f"{target_id}: public block {block_index + 1}/{BLOCKS} scored")

    states: dict[str, np.ndarray] = {}
    aggregate_sha256: dict[str, str] = {}
    aggregate_pre_standardization: dict[str, dict[str, float]] = {}
    state_sha256: dict[str, str] = {}
    for arm in ARMS:
        prefix = _prefix_sums(block_z[arm])[BLOCKS]
        states[arm], aggregate_mean, aggregate_std = _walsh_state(
            prefix, codebook.signs
        )
        aggregate_sha256[arm] = _array_sha256(prefix)
        aggregate_pre_standardization[arm] = {
            "mean": aggregate_mean,
            "sample_std_ddof1": aggregate_std,
            "minimum_allowed_sample_std": MIN_AGGREGATE_SAMPLE_STD,
        }
        state_sha256[arm] = _array_sha256(states[arm])
    freeze: dict[str, object] = {
        "schema": "o1-256-parent-criticality-walsh-public-field-freeze-v1",
        "attempt_id": ATTEMPT_ID,
        "target_id": target_id,
        "public_view_sha256": public.digest(),
        "deployment_input_type": "PublicTargetView-only",
        "target_key_inputs": 0,
        "target_internal_trace_inputs": 0,
        "blocks": BLOCKS,
        "rounds": ROUNDS,
        "unknown_key_bits": KEY_BITS,
        "reader_weights_sha256": READER_SHA256,
        "score_pipeline": (
            "exact O1C-0057 per-block O1C-0043 reader -> per-block candidate "
            "z-score -> unweighted prefix-eight sum -> aggregate z-score"
        ),
        "codebook": dict(codebook.description),
        "natural_field_sha256": natural_field_sha256,
        "instance_sha256": instance_sha256,
        "block_score_sha256": block_score_sha256,
        "prefix8_score_sha256": aggregate_sha256,
        "prefix8_pre_standardization": aggregate_pre_standardization,
        "walsh_state_sha256": state_sha256,
        "primary_live_state_bytes": KEY_BITS * 8,
        "all_arm_live_state_bytes": len(ARMS) * KEY_BITS * 8,
        "carrier_equation": (
            "M_i=(1/sqrt(4096))*sum_u zscore(S_Y(a xor G^T u))*(-1)^(a xor G^T u)_i"
        ),
    }
    freeze_sha = _sha256(_canonical_bytes(freeze))
    return PublicFieldResult(states, freeze, freeze_sha)


def _labels(key: bytes) -> np.ndarray:
    if not isinstance(key, bytes) or len(key) != 32:
        raise WalshLockinError("key label differs")
    return np.asarray(key_bits(key), dtype=np.float64)


def _truth_spins(key: bytes) -> np.ndarray:
    return np.asarray(1.0 - 2.0 * _labels(key), dtype=np.float64)


def _alignment(state: np.ndarray, key: bytes) -> float:
    values = np.asarray(state, dtype=np.float64)
    if values.shape != (KEY_BITS,) or not np.isfinite(values).all():
        raise WalshLockinError("alignment state differs")
    return float(np.mean(values * _truth_spins(key), dtype=np.float64))


def _normalized_alignment(state: np.ndarray, key: bytes) -> float:
    values = np.asarray(state, dtype=np.float64)
    raw = _alignment(values, key)
    rms = float(np.sqrt(np.mean(np.square(values), dtype=np.float64)))
    if not math.isfinite(rms) or rms <= 0.0:
        raise WalshLockinError("alignment state has zero RMS")
    result = raw / rms
    if not math.isfinite(result):
        raise WalshLockinError("normalized alignment is non-finite")
    return result


def _raw_sign_correct(state: np.ndarray, key: bytes) -> int:
    predicted = (np.asarray(state) < 0.0).astype(np.uint8)
    return int(np.sum(predicted == key_bits(key)))


def _nll_bits(logits: np.ndarray, labels: np.ndarray) -> np.ndarray:
    values = np.asarray(logits, dtype=np.float64)
    truth = np.asarray(labels, dtype=np.float64)
    if (
        values.ndim != 2
        or values.shape != truth.shape
        or values.shape[1] != KEY_BITS
        or not np.isfinite(values).all()
        or not np.isin(truth, (0.0, 1.0)).all()
    ):
        raise WalshLockinError("NLL panel differs")
    nats = np.logaddexp(0.0, values) - truth * values
    return np.asarray(
        np.sum(nats, axis=1, dtype=np.float64) / math.log(2.0),
        dtype=np.float64,
    )


def _choose_alpha(
    states: np.ndarray, labels: np.ndarray
) -> tuple[float, list[dict[str, float]]]:
    values = np.asarray(states, dtype=np.float64)
    truth = np.asarray(labels, dtype=np.float64)
    if values.shape != (TARGETS_PER_SPLIT, KEY_BITS) or truth.shape != values.shape:
        raise WalshLockinError("calibration panel differs")
    rows: list[dict[str, float]] = []
    best: tuple[float, float] | None = None
    for alpha in ALPHAS:
        logits = -alpha * values
        code_length = float(np.mean(_nll_bits(logits, truth)))
        rows.append({"alpha": alpha, "mean_code_length_bits": code_length})
        candidate = (code_length, alpha)
        if best is None or candidate < best:
            best = candidate
    if best is None:
        raise WalshLockinError("calibration grid is empty")
    return best[1], rows


def _byte_order(public: PublicTargetView, byte_index: int, value: int) -> bytes:
    return hashlib.shake_256(
        DATA_DOMAIN
        + b"\0BYTE-TIE-ORDER\0"
        + bytes.fromhex(public.digest())
        + struct.pack("<HB", byte_index, value)
    ).digest(16)


def _byte_ranks(logits: np.ndarray, key: bytes, public: PublicTargetView) -> list[int]:
    values = np.arange(256, dtype=np.uint16)
    value_bits = ((values[:, None] >> np.arange(8, dtype=np.uint16)) & 1).astype(
        np.float64
    )
    ranks: list[int] = []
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


def _decoy_keys(public: PublicTargetView) -> tuple[bytes, ...]:
    public_digest = bytes.fromhex(public.digest())
    seen: set[bytes] = set()
    result: list[bytes] = []
    ordinal = 0
    while len(result) < JOINT_DECOYS:
        candidate = hashlib.shake_256(
            DATA_DOMAIN
            + b"\0INDEPENDENT-JOINT-DECOY\0"
            + public_digest
            + struct.pack("<Q", ordinal)
        ).digest(32)
        ordinal += 1
        if candidate not in seen:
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
    if len(decoys) != JOINT_DECOYS:
        raise WalshLockinError("joint decoy count differs")
    candidates = (*decoys, truth)
    bit_panel = np.stack([key_bits(candidate) for candidate in candidates]).astype(
        np.float64
    )
    scores = np.dot(bit_panel, logits)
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


def _top_k_keys(logits: np.ndarray, limit: int = TOP_K) -> tuple[bytes, ...]:
    values = np.asarray(logits, dtype=np.float64)
    if values.shape != (KEY_BITS,) or not np.isfinite(values).all() or limit != TOP_K:
        raise WalshLockinError("top-K request differs")
    logp1 = -np.logaddexp(0.0, -values)
    logp0 = -np.logaddexp(0.0, values)
    beam: list[tuple[float, int]] = [(0.0, 0)]
    for coordinate in range(KEY_BITS):
        expanded: list[tuple[float, int]] = []
        bit_mask = 1 << coordinate
        for score, candidate in beam:
            expanded.append((score + float(logp0[coordinate]), candidate))
            expanded.append((score + float(logp1[coordinate]), candidate | bit_mask))
        beam = heapq.nlargest(limit, expanded, key=lambda row: (row[0], -row[1]))
    result = tuple(candidate.to_bytes(32, "little") for _score, candidate in beam)
    if len(result) != TOP_K or len(set(result)) != TOP_K:
        raise WalshLockinError("factorized top-K panel differs")
    return result


def _verified(public: PublicTargetView, candidate: bytes) -> bool:
    if len(candidate) != 32:
        raise WalshLockinError("verification candidate differs")
    first = chacha20_blocks(candidate, public.counter_schedule[0], public.nonce, 1)
    if first[0] != public.output_blocks[0]:
        return False
    return (
        chacha20_blocks(candidate, public.counter_schedule[0], public.nonce, BLOCKS)
        == public.output_blocks
    )


def _freeze_candidates(
    targets: Sequence[SealedTarget], logits: Mapping[str, np.ndarray]
) -> tuple[
    tuple[tuple[bytes, ...], ...],
    dict[str, tuple[tuple[bytes, ...], ...]],
    dict[str, tuple[tuple[bytes, ...], ...]],
    dict[str, object],
]:
    if set(logits) != set(ARMS) or len(targets) != TARGETS_PER_SPLIT:
        raise WalshLockinError("candidate freeze panel differs")
    if any(target.phase != "SEALED" or target.label_reads for target in targets):
        raise WalshLockinError("holdout label read before candidate freeze")
    decoys = tuple(_decoy_keys(target.public) for target in targets)
    beams: dict[str, tuple[tuple[bytes, ...], ...]] = {}
    verified: dict[str, tuple[tuple[bytes, ...], ...]] = {}
    for arm in ARMS:
        panel = np.asarray(logits[arm], dtype=np.float64)
        if panel.shape != (TARGETS_PER_SPLIT, KEY_BITS):
            raise WalshLockinError("holdout logit panel differs")
        beams[arm] = tuple(_top_k_keys(row) for row in panel)
        for row_index, beam in enumerate(beams[arm]):
            map_key = bits_to_key((panel[row_index] > 0.0).astype(np.uint8))
            if beam[0] != map_key:
                raise WalshLockinError("MAP is not first in factorized beam")
        verified[arm] = tuple(
            tuple(
                candidate
                for candidate in beam
                if _verified(targets[target_index].public, candidate)
            )
            for target_index, beam in enumerate(beams[arm])
        )
    decoy_hashes = [_sha256(b"".join(panel)) for panel in decoys]
    beam_hashes = {
        arm: [_sha256(b"".join(panel)) for panel in beams[arm]] for arm in ARMS
    }
    freeze: dict[str, object] = {
        "joint_decoys_per_target": JOINT_DECOYS,
        "joint_decoy_panels_sha256": decoy_hashes,
        "factorized_top_k": TOP_K,
        "map_included_as_beam_index_zero": True,
        "beam_panels_sha256": beam_hashes,
        "enumerated_map_top256_candidates_checked_per_arm_per_target": TOP_K,
        "public_verification_completed_before_holdout_labels": True,
        "verified_candidate_sha256": {
            arm: [
                [_sha256(candidate) for candidate in target_verified]
                for target_verified in verified[arm]
            ]
            for arm in ARMS
        },
        "all_panels_publicly_derived_without_labels": True,
    }
    freeze["candidate_freeze_sha256"] = _sha256(_canonical_bytes(freeze))
    return decoys, beams, verified, freeze


@dataclass
class _ArmMetrics:
    code_lengths: list[float]
    correct_bits: list[int]
    byte_ranks: list[list[int]]
    joint_ranks: list[int]
    truth_in_top256: int = 0
    enumerated_candidates_checked: int = 0
    publicly_verified_candidates: int = 0
    publicly_verified_true_keys: int = 0
    verified_candidate_sha256: list[str] | None = None

    def __post_init__(self) -> None:
        if self.verified_candidate_sha256 is None:
            self.verified_candidate_sha256 = []


def _score_holdout(
    *,
    logits: Mapping[str, np.ndarray],
    targets: Sequence[SealedTarget],
    keys: Sequence[bytes],
    decoys: Sequence[Sequence[bytes]],
    beams: Mapping[str, Sequence[Sequence[bytes]]],
    verified_panels: Mapping[str, Sequence[Sequence[bytes]]],
) -> dict[str, dict[str, object]]:
    if (
        set(logits) != set(ARMS)
        or set(beams) != set(ARMS)
        or set(verified_panels) != set(ARMS)
        or len(targets) != TARGETS_PER_SPLIT
        or len(keys) != TARGETS_PER_SPLIT
        or len(decoys) != TARGETS_PER_SPLIT
    ):
        raise WalshLockinError("holdout scoring panel differs")
    label_panel = np.stack([_labels(key) for key in keys])
    all_logits = {
        **{arm: np.asarray(logits[arm], dtype=np.float64) for arm in ARMS},
        "public_prior": np.zeros((TARGETS_PER_SPLIT, KEY_BITS), dtype=np.float64),
    }
    accumulators = {
        name: _ArmMetrics([], [], [], [], verified_candidate_sha256=[])
        for name in (*ARMS, "public_prior")
    }
    for name, panel in all_logits.items():
        accumulators[name].code_lengths.extend(
            float(value) for value in _nll_bits(panel, label_panel)
        )
    for index, (target, truth) in enumerate(zip(targets, keys, strict=True)):
        if truth in set(decoys[index]):
            raise WalshLockinError("truth collides with pre-frozen joint decoys")
        for name, panel in all_logits.items():
            row = panel[index]
            acc = accumulators[name]
            prediction = (row > 0.0).astype(np.uint8)
            acc.correct_bits.append(int(np.sum(prediction == label_panel[index])))
            acc.byte_ranks.append(_byte_ranks(row, truth, target.public))
            acc.joint_ranks.append(
                _truth_rank(row, target.public, truth, decoys[index])
            )
            if name == "public_prior":
                continue
            beam = tuple(beams[name][index])
            if len(beam) != TOP_K or beam[0] != bits_to_key(prediction):
                raise WalshLockinError("frozen MAP/top-K scoring panel differs")
            if truth in beam:
                acc.truth_in_top256 += 1
            verified = tuple(verified_panels[name][index])
            if any(candidate not in beam for candidate in verified):
                raise WalshLockinError("pre-label verified candidate escapes beam")
            acc.enumerated_candidates_checked += len(beam)
            cast(list[str], acc.verified_candidate_sha256).extend(
                _sha256(candidate) for candidate in verified
            )
            acc.publicly_verified_candidates += len(verified)
            acc.publicly_verified_true_keys += int(truth in verified)

    public_joint = accumulators["public_prior"].joint_ranks
    result: dict[str, dict[str, object]] = {}
    for name, acc in accumulators.items():
        code_lengths = np.asarray(acc.code_lengths, dtype=np.float64)
        compressions = KEY_BITS - code_lengths
        flat_byte_ranks = [rank for ranks in acc.byte_ranks for rank in ranks]
        byte_gains = [math.log2(256.0 / rank) for rank in flat_byte_ranks]
        joint_gains = [
            math.log2((JOINT_DECOYS + 1.0) / rank) for rank in acc.joint_ranks
        ]
        joint_over_public = [
            math.log2(public_rank / rank)
            for public_rank, rank in zip(public_joint, acc.joint_ranks, strict=True)
        ]
        folds = []
        for fold in range(TARGETS_PER_SPLIT):
            local_bytes = acc.byte_ranks[fold]
            folds.append(
                {
                    "fold": fold,
                    "targets": 1,
                    "compression_bits_per_key": float(compressions[fold]),
                    "byte_log_rank_gain_bits": float(
                        np.mean([math.log2(256.0 / rank) for rank in local_bytes])
                    ),
                    "joint_gain_over_public_order_bits": float(joint_over_public[fold]),
                }
            )
        result[name] = {
            "targets": TARGETS_PER_SPLIT,
            "mean_code_length_bits": float(np.mean(code_lengths)),
            "mean_compression_bits_per_key": float(np.mean(compressions)),
            "effective_residual_domain_log2_bits": float(np.mean(code_lengths)),
            "mean_post_freeze_correct_bits_diagnostic": float(
                np.mean(acc.correct_bits)
            ),
            "minimum_post_freeze_correct_bits_diagnostic": int(min(acc.correct_bits)),
            "maximum_post_freeze_correct_bits_diagnostic": int(max(acc.correct_bits)),
            "mean_byte_log_rank_gain_bits": float(np.mean(byte_gains)),
            "geometric_byte_rank": float(
                2.0 ** np.mean(np.log2(np.asarray(flat_byte_ranks, dtype=np.float64)))
            ),
            "rank1_bytes": int(sum(rank == 1 for rank in flat_byte_ranks)),
            "mean_joint_log_rank_gain_bits": float(np.mean(joint_gains)),
            "mean_joint_gain_over_public_order_bits": float(np.mean(joint_over_public)),
            "geometric_joint_truth_rank": float(
                2.0 ** np.mean(np.log2(np.asarray(acc.joint_ranks, dtype=np.float64)))
            ),
            "minimum_joint_truth_rank": int(min(acc.joint_ranks)),
            "maximum_joint_truth_rank": int(max(acc.joint_ranks)),
            "joint_rank1_targets": int(sum(rank == 1 for rank in acc.joint_ranks)),
            "joint_decoys_per_target": JOINT_DECOYS,
            "top_k": TOP_K if name != "public_prior" else 0,
            "truth_in_top256": acc.truth_in_top256,
            "enumerated_map_top256_candidates_checked": (
                acc.enumerated_candidates_checked
            ),
            "publicly_verified_candidate_keys": acc.publicly_verified_candidates,
            "publicly_verified_true_keys": acc.publicly_verified_true_keys,
            "verified_candidate_key_sha256": sorted(
                cast(list[str], acc.verified_candidate_sha256)
            ),
            "recovered_key_bits_claimed": (
                256 if acc.publicly_verified_true_keys else 0
            ),
            "folds": folds,
        }
    return result


def _metric_float(row: Mapping[str, object], key: str) -> float:
    value = row.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise WalshLockinError(f"metric {key} differs")
    result = float(value)
    if not math.isfinite(result):
        raise WalshLockinError(f"metric {key} is non-finite")
    return result


def _metric_int(row: Mapping[str, object], key: str) -> int:
    value = row.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise WalshLockinError(f"metric {key} differs")
    return value


def _fold_rows(row: Mapping[str, object]) -> Sequence[Mapping[str, object]]:
    folds = row.get("folds")
    if not isinstance(folds, list) or any(
        not isinstance(item, Mapping) for item in folds
    ):
        raise WalshLockinError("fold metrics differ")
    return cast(Sequence[Mapping[str, object]], folds)


def _promotion_gate(scores: Mapping[str, Mapping[str, object]]) -> dict[str, object]:
    primary = scores["primary"]
    control = scores["key_rotated"]
    prior = scores["public_prior"]
    exact = _metric_int(primary, "publicly_verified_true_keys") > 0
    compression = _metric_float(primary, "mean_compression_bits_per_key")
    control_compression = _metric_float(control, "mean_compression_bits_per_key")
    byte_margin_prior = _metric_float(
        primary, "mean_byte_log_rank_gain_bits"
    ) - _metric_float(prior, "mean_byte_log_rank_gain_bits")
    byte_margin_control = _metric_float(
        primary, "mean_byte_log_rank_gain_bits"
    ) - _metric_float(control, "mean_byte_log_rank_gain_bits")
    joint_margin_public = _metric_float(
        primary, "mean_joint_gain_over_public_order_bits"
    )
    joint_margin_control = _metric_float(
        primary, "mean_joint_log_rank_gain_bits"
    ) - _metric_float(control, "mean_joint_log_rank_gain_bits")
    positive_folds = sum(
        _metric_float(row, "compression_bits_per_key") > 0.0
        for row in _fold_rows(primary)
    )
    positive_control_margin_folds = sum(
        _metric_float(primary_row, "compression_bits_per_key")
        - _metric_float(control_row, "compression_bits_per_key")
        > 0.0
        for primary_row, control_row in zip(
            _fold_rows(primary), _fold_rows(control), strict=True
        )
    )
    passed = exact or (
        compression >= 0.5
        and compression - control_compression >= 0.5
        and positive_folds >= 3
        and positive_control_margin_folds >= 3
        and byte_margin_prior >= 0.10
        and byte_margin_control > 0.0
        and joint_margin_public >= 0.5
        and joint_margin_control > 0.0
    )
    return {
        "passed": passed,
        "exact_public_verification_alternative": exact,
        "primary_compression_bits_per_key": compression,
        "compression_margin_over_key_rotated": compression - control_compression,
        "positive_compression_folds": positive_folds,
        "positive_control_margin_folds": positive_control_margin_folds,
        "byte_gain_margin_over_public_order_bits": byte_margin_prior,
        "byte_gain_margin_over_key_rotated_bits": byte_margin_control,
        "joint_gain_over_public_order_bits": joint_margin_public,
        "joint_gain_margin_over_key_rotated_bits": joint_margin_control,
    }


def _applicability_fingerprint() -> tuple[dict[str, object], str]:
    row: dict[str, object] = {
        "schema": "o1-256-walsh-lockin-applicability-fingerprint-v1",
        "upstream_score_semantics": (
            "frozen O1C-0057 eight-block unweighted sum of per-block "
            "O1C-0043 parent-criticality candidate z-scores"
        ),
        "upstream_reader_weights_sha256": READER_SHA256,
        "blocks": BLOCKS,
        "population_geometry": "one public affine F2^12 codebook of 4096 keys",
        "generator_constraints": "256 distinct nonzero columns plus full-row-rank witness",
        "carrier": "exact candidate-bit Walsh sign",
        "state_update": "global centered correlation into 256 float64 registers",
        "alpha_grid": list(ALPHAS),
        "local_one_bit_neighbours": 0,
        "selected_base_candidates": 0,
        "reopen_rule": (
            "A null closes this fingerprint. Reopening requires a semantically new "
            "upstream score/field hash that independently passes its own gate; seed, "
            "dimension, probe count, alpha, block-prefix or reader sweeps do not reopen it."
        ),
    }
    return row, _sha256(_canonical_bytes(row))


def _scientific_payload(result: Mapping[str, object]) -> dict[str, object]:
    excluded = {"recorded_at", "completed_at", "resources", "source", "reproducibility"}
    return {key: value for key, value in result.items() if key not in excluded}


def _split_freeze(
    rows: Sequence[PublicFieldResult], split: str
) -> tuple[dict[str, object], str]:
    freeze: dict[str, object] = {
        "schema": "o1-256-walsh-lockin-split-field-freeze-v1",
        "split": split,
        "target_count": len(rows),
        "target_freeze_sha256": [row.freeze_sha256 for row in rows],
        "primary_state_panel_sha256": _array_sha256(
            np.stack([row.states["primary"] for row in rows])
        ),
        "key_rotated_state_panel_sha256": _array_sha256(
            np.stack([row.states["key_rotated"] for row in rows])
        ),
        "label_reads_before_freeze": 0,
    }
    return freeze, _sha256(_canonical_bytes(freeze))


def run_science() -> dict[str, object]:
    recorded_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    wall_start = time.monotonic()
    cpu_start = time.process_time()
    children_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    paths, source_hashes = _source_contract()
    reader = _load_reader(paths)
    applicability, applicability_sha = _applicability_fingerprint()
    build_targets = [_target("build", index) for index in range(TARGETS_PER_SPLIT)]
    field_targets_scored = 0
    native_probe_branches = 0
    candidate_forward_evaluations = 0
    public_field_freezes: dict[str, list[Mapping[str, object]]] = {
        "build": [],
        "calibration": [],
        "holdout": [],
    }

    with tempfile.TemporaryDirectory(prefix="walsh-lockin-") as temporary:
        workspace = Path(temporary)
        sensor_build = build_native_sensor(
            source=paths["sensor_source"],
            tracer_header=paths["tracer_header"],
            cadical_include="/opt/homebrew/opt/cadical/include",
            cadical_library="/opt/homebrew/opt/cadical/lib/libcadical.a",
            output=workspace / "cadical-pair-sensor",
            expected_cadical_header_sha256=CADICAL_HEADER_SHA256,
            expected_cadical_library_sha256=CADICAL_LIBRARY_SHA256,
        )
        _progress("frozen native sensor built once; BUILD started")

        build_fields: list[PublicFieldResult] = []
        for target in build_targets:
            build_fields.append(
                _score_public_target(
                    target_id=target.target_id,
                    public=target.public,
                    sensor=sensor_build.executable,
                    paths=paths,
                    reader=reader,
                    workspace=workspace,
                )
            )
            field_targets_scored += 1
            native_probe_branches += BLOCKS * KEY_BITS * 2
            candidate_forward_evaluations += BLOCKS * CODEBOOK_SIZE
        public_field_freezes["build"] = [field.freeze for field in build_fields]
        build_freeze, build_freeze_sha = _split_freeze(build_fields, "build")
        if any(
            target.label_reads or target.phase != "SEALED" for target in build_targets
        ):
            raise WalshLockinError("BUILD label read before complete field freeze")
        build_keys = [target.reveal(build_freeze_sha) for target in build_targets]
        build_rows: list[dict[str, object]] = []
        for target, field, key in zip(
            build_targets, build_fields, build_keys, strict=True
        ):
            primary_alignment = _alignment(field.states["primary"], key)
            control_alignment = _alignment(field.states["key_rotated"], key)
            build_rows.append(
                {
                    "target_id": target.target_id,
                    "field_freeze_sha256": field.freeze_sha256,
                    "primary_alignment": primary_alignment,
                    "key_rotated_alignment": control_alignment,
                    "alignment_margin": primary_alignment - control_alignment,
                    "primary_normalized_alignment": _normalized_alignment(
                        field.states["primary"], key
                    ),
                    "key_rotated_normalized_alignment": _normalized_alignment(
                        field.states["key_rotated"], key
                    ),
                    "primary_raw_sign_correct_bits_diagnostic": _raw_sign_correct(
                        field.states["primary"], key
                    ),
                    "key_rotated_raw_sign_correct_bits_diagnostic": _raw_sign_correct(
                        field.states["key_rotated"], key
                    ),
                }
            )
        positive_build_targets = sum(
            _metric_float(row, "primary_alignment") > 0.0 for row in build_rows
        )
        mean_primary_alignment = float(
            np.mean([_metric_float(row, "primary_alignment") for row in build_rows])
        )
        mean_control_alignment = float(
            np.mean([_metric_float(row, "key_rotated_alignment") for row in build_rows])
        )
        build_gate_passed = bool(
            positive_build_targets >= 3
            and mean_primary_alignment > mean_control_alignment
        )
        build_gate = {
            "passed": build_gate_passed,
            "minimum_positive_primary_targets": 3,
            "positive_primary_targets": positive_build_targets,
            "mean_primary_alignment": mean_primary_alignment,
            "mean_key_rotated_alignment": mean_control_alignment,
            "mean_primary_control_margin": mean_primary_alignment
            - mean_control_alignment,
            "rows": build_rows,
        }
        _progress(f"BUILD gate={'pass' if build_gate_passed else 'kill'}")

        calibration_section: dict[str, object] = {"executed": False}
        holdout_section: dict[str, object] = {"executed": False}
        metrics: dict[str, object] = {
            "build_gate": build_gate,
            "calibration": calibration_section,
            "holdout": holdout_section,
            "promotion_gate": {"passed": False, "not_reached": True},
            "recovered_key_bits_claimed": 0,
            "exact_key_recovery_claimed": False,
        }
        classification = "NO_WALSH_LOCKIN_BUILD_DIRECTION"

        if build_gate_passed:
            calibration_targets = [
                _target("calibration", index) for index in range(TARGETS_PER_SPLIT)
            ]
            calibration_fields: list[PublicFieldResult] = []
            for target in calibration_targets:
                calibration_fields.append(
                    _score_public_target(
                        target_id=target.target_id,
                        public=target.public,
                        sensor=sensor_build.executable,
                        paths=paths,
                        reader=reader,
                        workspace=workspace,
                    )
                )
                field_targets_scored += 1
                native_probe_branches += BLOCKS * KEY_BITS * 2
                candidate_forward_evaluations += BLOCKS * CODEBOOK_SIZE
            public_field_freezes["calibration"] = [
                field.freeze for field in calibration_fields
            ]
            calibration_freeze, calibration_freeze_sha = _split_freeze(
                calibration_fields, "calibration"
            )
            if any(
                target.label_reads or target.phase != "SEALED"
                for target in calibration_targets
            ):
                raise WalshLockinError("CAL label read before complete field freeze")
            calibration_keys = [
                target.reveal(calibration_freeze_sha) for target in calibration_targets
            ]
            calibration_labels = np.stack([_labels(key) for key in calibration_keys])
            alpha: dict[str, float] = {}
            alpha_grid: dict[str, list[dict[str, float]]] = {}
            for arm in ARMS:
                state_panel = np.stack(
                    [field.states[arm] for field in calibration_fields]
                )
                alpha[arm], alpha_grid[arm] = _choose_alpha(
                    state_panel, calibration_labels
                )
            calibration_section = {
                "executed": True,
                "field_freeze": calibration_freeze,
                "field_freeze_sha256": calibration_freeze_sha,
                "alpha_grid": list(ALPHAS),
                "selected_alpha": alpha,
                "grid_metrics": alpha_grid,
                "primary_nonzero_gate_passed": alpha["primary"] > 0.0,
                "label_sha256_post_freeze": _sha256(b"".join(calibration_keys)),
            }
            metrics["calibration"] = calibration_section
            if alpha["primary"] == 0.0:
                classification = "NO_WALSH_LOCKIN_CALIBRATION"
                _progress("CAL selected primary alpha=0; HOLDOUT skipped")
            else:
                holdout_targets = [
                    _target("holdout", index) for index in range(TARGETS_PER_SPLIT)
                ]
                holdout_fields: list[PublicFieldResult] = []
                for target in holdout_targets:
                    holdout_fields.append(
                        _score_public_target(
                            target_id=target.target_id,
                            public=target.public,
                            sensor=sensor_build.executable,
                            paths=paths,
                            reader=reader,
                            workspace=workspace,
                        )
                    )
                    field_targets_scored += 1
                    native_probe_branches += BLOCKS * KEY_BITS * 2
                    candidate_forward_evaluations += BLOCKS * CODEBOOK_SIZE
                public_field_freezes["holdout"] = [
                    field.freeze for field in holdout_fields
                ]
                holdout_field_freeze, holdout_field_freeze_sha = _split_freeze(
                    holdout_fields, "holdout"
                )
                holdout_logits = {
                    arm: -alpha[arm]
                    * np.stack([field.states[arm] for field in holdout_fields])
                    for arm in ARMS
                }
                decoys, beams, verified_panels, candidate_freeze = _freeze_candidates(
                    holdout_targets, holdout_logits
                )
                logit_freeze: dict[str, object] = {
                    "schema": "o1-256-walsh-lockin-holdout-logit-freeze-v1",
                    "field_freeze": holdout_field_freeze,
                    "field_freeze_sha256": holdout_field_freeze_sha,
                    "public_panel_sha256": _sha256(
                        _canonical_bytes(
                            [target.public.describe() for target in holdout_targets]
                        )
                    ),
                    "primary_logits_sha256": _array_sha256(holdout_logits["primary"]),
                    "key_rotated_logits_sha256": _array_sha256(
                        holdout_logits["key_rotated"]
                    ),
                    "selected_alpha": alpha,
                    "candidate_freeze": candidate_freeze,
                    "holdout_label_reads": 0,
                }
                logit_freeze_sha = _sha256(_canonical_bytes(logit_freeze))
                if any(
                    target.label_reads or target.phase != "SEALED"
                    for target in holdout_targets
                ):
                    raise WalshLockinError("HOLDOUT label read before logit freeze")
                _progress(f"HOLDOUT logits/candidates frozen: {logit_freeze_sha}")
                holdout_keys = [
                    target.reveal(logit_freeze_sha) for target in holdout_targets
                ]
                scores = _score_holdout(
                    logits=holdout_logits,
                    targets=holdout_targets,
                    keys=holdout_keys,
                    decoys=decoys,
                    beams=beams,
                    verified_panels=verified_panels,
                )
                promotion = _promotion_gate(scores)
                primary_exact = (
                    _metric_int(scores["primary"], "publicly_verified_true_keys")
                    > 0
                )
                control_exact = (
                    _metric_int(
                        scores["key_rotated"], "publicly_verified_true_keys"
                    )
                    > 0
                )
                if primary_exact:
                    classification = "WALSH_LOCKIN_EXACT_OR_TOP256_RECOVERY"
                elif control_exact:
                    classification = "KEY_ROTATED_CONTROL_EXACT_OR_TOP256_RECOVERY"
                elif bool(promotion["passed"]):
                    classification = "WALSH_LOCKIN_BLIND_FULL256_SIGNAL"
                else:
                    classification = "NO_WALSH_LOCKIN_FULL256_SIGNAL"
                exact_any = primary_exact or control_exact
                holdout_section = {
                    "executed": True,
                    "logit_freeze": logit_freeze,
                    "logit_freeze_sha256": logit_freeze_sha,
                    "labels_read_only_after_logit_decoy_map_top256_freeze": True,
                    "label_sha256_post_freeze": _sha256(b"".join(holdout_keys)),
                    "scores": scores,
                }
                metrics.update(
                    {
                        "holdout": holdout_section,
                        "promotion_gate": promotion,
                        "recovered_key_bits_claimed": 256 if exact_any else 0,
                        "exact_key_recovery_claimed": exact_any,
                    }
                )
                _progress(f"HOLDOUT scoring complete: {classification}")

    applicability_row = dict(applicability)
    applicability_row["fingerprint_sha256"] = applicability_sha
    result: dict[str, object] = {
        "schema": SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": classification,
        "scope": "BUILD_FULL256_PUBLIC_CAUSAL_WALSH_LOCKIN",
        "hypothesis": (
            "The prospective O1C-0057 eight-block complete-key score contains a "
            "weak target-aligned first-order Walsh component that a global "
            "orthogonal lock-in field can convert into blind Full256 entropy/rank."
        ),
        "recorded_at": recorded_at,
        "completed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mechanism": {
            "material_upstream_change": (
                "global affine-codebook score-response field; not local one-bit "
                "derivatives, passive output features, graph width, FFQ features, or P8"
            ),
            "blocks": BLOCKS,
            "rounds": ROUNDS,
            "unknown_key_bits": KEY_BITS,
            "code_dimension": CODE_DIMENSION,
            "candidate_queries_per_target": CODEBOOK_SIZE,
            "codebook_constructor": (
                "seed=SHAKE256(domain||public_digest); choose 12 basis masks plus "
                "244 SHA256-ordered distinct nonzero 12-bit masks; independently "
                "SHA256-order them onto key coordinates; public SHAKE affine offset; "
                "enumerate u=0..4095 as K(u)=a xor G^T u"
            ),
            "carrier_count": KEY_BITS,
            "carrier_balance_per_coordinate": [CODEBOOK_SIZE // 2, CODEBOOK_SIZE // 2],
            "pairwise_orthogonal_carriers": True,
            "reader_weights_sha256": READER_SHA256,
            "arms": list(ARMS),
            "claim_controls": ["public_prior", "key_rotated"],
            "clause_rotated_claimed_or_reported": False,
            "sign_convention": {
                "upstream_score": "higher O1C-0057 score is better",
                "carrier": "(-1)^candidate_bit; bit0=+1 and bit1=-1",
                "state_vote": "M_i>0 votes truth bit 0",
                "truth_spin": "(-1)^truth_bit",
                "build_alignment": "mean_i(M_i*truth_spin_i)",
                "bit1_logit": "-alpha*M_i with alpha nonnegative",
                "post_freeze_map_tie": "logit>0 selects bit1; zero selects bit0",
            },
            "alpha_grid": list(ALPHAS),
            "primary_state_bytes": KEY_BITS * 8,
            "all_arm_state_bytes": len(ARMS) * KEY_BITS * 8,
            "retained_full_codebook_score_table_rows": 0,
            "full4096_table_surrogate_used": False,
            "applicability": applicability_row,
        },
        "public_field_freezes": public_field_freezes,
        "protocol": {
            "build_targets": TARGETS_PER_SPLIT,
            "build_early_gate": (
                "primary truth-spin alignment positive on >=3/4 and mean primary "
                "alignment strictly above key-rotated"
            ),
            "calibration_targets_if_build_passes": TARGETS_PER_SPLIT,
            "calibration_selects_only_nonnegative_alpha": True,
            "holdout_targets_only_if_primary_alpha_nonzero": TARGETS_PER_SPLIT,
            "factorized_top_k": TOP_K,
            "independent_joint_decoys": JOINT_DECOYS,
            "every_map_top256_candidate_publicly_verified": True,
            "truth_access_rule": (
                "each split field freezes before its labels; all HOLDOUT logits, "
                "decoys, MAP and top-256 beams freeze before any HOLDOUT label"
            ),
        },
        "metrics": metrics,
        "promotion_contract": {
            "exact_alternative": (
                "any pre-label-frozen MAP/top-256 candidate verifies all eight "
                "public Full20 blocks and equals the post-freeze revealed key"
            ),
            "minimum_primary_compression_bits_per_key": 0.5,
            "minimum_compression_margin_over_key_rotated": 0.5,
            "minimum_positive_primary_folds_of_four": 3,
            "minimum_positive_control_margin_folds_of_four": 3,
            "minimum_byte_gain_over_public_order_bits": 0.10,
            "require_positive_byte_margin_over_key_rotated": True,
            "minimum_joint_gain_over_public_order_bits": 0.5,
            "require_positive_joint_margin_over_key_rotated": True,
        },
        "claim_boundary": {
            "all_256_key_bits_unknown_at_deployment": True,
            "deployment_uses_only_counter_nonce_output_and_public_solver_trace": True,
            "build_only": True,
            "fresh_or_development_target_claimed": False,
            "page_burns": 0,
            "solver_search_calls": 0,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "gpu_or_mps": False,
            "post_freeze_correct_bit_counts_are_diagnostics_not_recovered_bits": True,
            "recovered_bits_require_publicly_verified_complete_key": True,
            "null_closes_only_exact_applicability_fingerprint": applicability_sha,
        },
        "resources": {
            "wall_seconds": time.monotonic() - wall_start,
            "cpu_seconds": time.process_time() - cpu_start,
            "child_user_seconds": resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime
            - children_start.ru_utime,
            "child_system_seconds": resource.getrusage(
                resource.RUSAGE_CHILDREN
            ).ru_stime
            - children_start.ru_stime,
            "peak_rss_bytes": _rss_bytes(),
            "native_sensor_builds": 1,
            "public_field_targets_scored": field_targets_scored,
            "native_probe_branches": native_probe_branches,
            "candidate_forward_evaluations": candidate_forward_evaluations,
            "maximum_concurrent_targets": 1,
            "gpu_or_mps": False,
        },
        "source": {
            "screen_path": str(Path(__file__).resolve().relative_to(ROOT)),
            "screen_sha256": _sha256_file(Path(__file__).resolve()),
            "frozen_source_sha256": source_hashes,
            "all_frozen_source_hashes_verified_before_sensor_build": True,
        },
    }
    scientific_sha = _sha256(_canonical_bytes(_scientific_payload(result)))
    result["reproducibility"] = {
        "canonical_json": "ASCII UTF-8; sorted keys; compact separators; no NaN",
        "scientific_payload_sha256": scientific_sha,
        "dynamic_timestamps_resources_and_source_hashes_excluded": True,
        "one_shot_output_refuses_overwrite": True,
    }
    if _sha256(_canonical_bytes(_scientific_payload(result))) != scientific_sha:
        raise WalshLockinError("scientific payload hash differs")
    return result


def run_self_test() -> dict[str, object]:
    paths, source_hashes = _source_contract()
    reader = _load_reader(paths)
    target_a = _target("self-test", 0)
    target_b = _target("self-test", 0)
    code_a = _affine_codebook(target_a.public)
    code_b = _affine_codebook(target_b.public)
    if (
        code_a.keys != code_b.keys
        or code_a.columns != code_b.columns
        or code_a.offset != code_b.offset
        or not np.array_equal(code_a.signs, code_b.signs)
    ):
        raise WalshLockinError("codebook determinism self-test failed")
    diagonal = np.asarray(
        np.sum(np.square(code_a.signs), axis=0, dtype=np.float64),
        dtype=np.float64,
    )
    pair_witnesses = np.asarray(
        [
            np.sum(
                code_a.signs[:, coordinate]
                * code_a.signs[:, (coordinate + shift) % KEY_BITS],
                dtype=np.float64,
            )
            for shift in (1, 73)
            for coordinate in range(KEY_BITS)
        ],
        dtype=np.float64,
    )
    if not np.array_equal(
        diagonal, np.full(KEY_BITS, CODEBOOK_SIZE, dtype=np.float64)
    ) or np.any(pair_witnesses != 0.0):
        raise WalshLockinError("carrier orthogonality self-test failed")
    hidden = np.asarray(
        [1.0 if (index * 73 + 19) % 257 < 128 else -1.0 for index in range(KEY_BITS)],
        dtype=np.float64,
    )
    synthetic_scores = np.asarray(
        np.sum(code_a.signs * hidden[None, :], axis=1, dtype=np.float64),
        dtype=np.float64,
    )
    state, synthetic_mean, synthetic_std = _walsh_state(synthetic_scores, code_a.signs)
    if (
        not np.array_equal(np.sign(state), hidden)
        or not math.isclose(synthetic_mean, 0.0, abs_tol=1.0e-12)
        or synthetic_std <= MIN_AGGREGATE_SAMPLE_STD
        or float(np.dot(state, hidden)) <= float(np.dot(state, -hidden))
    ):
        raise WalshLockinError("synthetic lock-in recovery self-test failed")
    flat_rejected = False
    try:
        _walsh_state(np.ones(CODEBOOK_SIZE, dtype=np.float64), code_a.signs)
    except RuntimeError:
        flat_rejected = True
    if not flat_rejected:
        raise WalshLockinError("flat aggregate score was not rejected")
    truth_key = target_a.reveal(_sha256(_canonical_bytes(code_a.description)))
    truth_bits = _labels(truth_key)
    strong_logits = np.where(truth_bits > 0.5, 32.0, -32.0)
    beam = _top_k_keys(strong_logits)
    if beam[0] != truth_key or not _verified(target_a.public, beam[0]):
        raise WalshLockinError("MAP/top-K public verification self-test failed")
    zero_logits = np.zeros(KEY_BITS, dtype=np.float64)
    zero_beam = _top_k_keys(zero_logits)
    zero_map = bits_to_key((zero_logits > 0.0).astype(np.uint8))
    if zero_beam[0] != bytes(32) or zero_map != zero_beam[0]:
        raise WalshLockinError("zero-logit MAP/beam tie self-test failed")
    decoys = _decoy_keys(target_a.public)
    if truth_key in decoys or len(decoys) != len(set(decoys)):
        raise WalshLockinError("independent decoy self-test failed")
    return {
        "schema": SELF_TEST_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": "SELF_TEST_PASS",
        "science_claimed": False,
        "checks": {
            "frozen_source_hashes": source_hashes,
            "reader_weights_sha256": array_sha256(reader, "<f8"),
            "codebook_deterministic": True,
            "candidate_count": len(code_a.keys),
            "candidate_keys_unique": len(set(code_a.keys)),
            "generator_full_row_rank": True,
            "carriers_exactly_balanced": True,
            "carrier_norm_sha256": _array_sha256(diagonal),
            "carrier_zero_pair_witnesses": int(pair_witnesses.size),
            "carrier_pair_witness_sha256": _array_sha256(pair_witnesses),
            "synthetic_all_256_signs_recovered": True,
            "synthetic_higher_score_sign_convention_monotone": True,
            "synthetic_pre_standardization_mean": synthetic_mean,
            "synthetic_pre_standardization_sample_std": synthetic_std,
            "synthetic_state_sha256": _array_sha256(state),
            "flat_aggregate_score_fail_closed": True,
            "minimum_aggregate_sample_std": MIN_AGGREGATE_SAMPLE_STD,
            "map_is_top256_index_zero": True,
            "zero_logit_map_is_zero_key_and_top256_index_zero": True,
            "map_public_full20_verified": True,
            "independent_decoy_count": len(decoys),
            "codebook_sha256": code_a.description["codebook_sha256"],
        },
        "source": {
            "screen_path": str(Path(__file__).resolve().relative_to(ROOT)),
            "screen_sha256": _sha256_file(Path(__file__).resolve()),
        },
    }


def _atomic_output(path: Path, payload: bytes) -> None:
    resolved_parent = path.parent.resolve(strict=True)
    resolved = resolved_parent / path.name
    if not resolved.is_relative_to(ROOT):
        raise WalshLockinError("output escapes lab")
    if resolved.exists():
        raise WalshLockinError("one-shot output already exists")
    temporary = resolved_parent / f".{resolved.name}.tmp-{os.getpid()}"
    descriptor: int | None = None
    try:
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o644,
        )
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = None
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, resolved)
        directory_descriptor = os.open(resolved_parent, os.O_RDONLY)
        try:
            os.fsync(directory_descriptor)
        finally:
            os.close(directory_descriptor)
    finally:
        if descriptor is not None:
            os.close(descriptor)
        temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run deterministic non-science algebra/lifecycle validation only",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="atomically create one canonical JSON result inside the lab",
    )
    arguments = parser.parse_args()
    result = run_self_test() if arguments.self_test else run_science()
    payload = _canonical_bytes(result) + b"\n"
    if arguments.output is None:
        sys.stdout.buffer.write(payload)
        sys.stdout.buffer.flush()
    else:
        _atomic_output(arguments.output, payload)
        print(
            _canonical_bytes(
                {
                    "attempt_id": ATTEMPT_ID,
                    "classification": result["classification"],
                    "output": str(arguments.output),
                    "output_sha256": _sha256(payload),
                }
            ).decode("ascii")
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
