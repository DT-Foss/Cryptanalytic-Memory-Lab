#!/usr/bin/env python3
"""Causal bounded-state O1 proof-cost reader over exact solver receipts.

Each solver proposal is scored before its result token is consumed.  The
completed receipt then updates a fixed-size selective+holographic O1 state for
the next proposal.  The primary target is ``log1p(delta_propagations)`` because
it is an honest, dense measure of proof work in the existing receipt corpus;
exact-core gains are retained for stratification but are too sparse to train as
the primary label.
"""

from __future__ import annotations

import argparse
import dataclasses
from datetime import datetime
import hashlib
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import platform
import random
import resource
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any, Mapping, Sequence

os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("VECLIB_MAXIMUM_THREADS", "1")

import numpy as np
import torch
from torch import Tensor, nn
import torch.nn.functional as F


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESEARCH = ROOT / "research"
CORE_SOURCE = ROOT / "src/o1_crypto_lab/o1_streaming_core.py"
CORPUS_DIR = HERE / "corpus"
CORPUS_MANIFEST = HERE / "CORPUS_MANIFEST.json"
RUN_DIR = HERE / "run"
CHECKPOINT_PATH = RUN_DIR / "proof_cost_o1.pt"
RESULT_PATH = RESEARCH / "O1C0153_PROOF_RECEIPT_STREAM_RESULT_20260722.json"
PREDICTIONS_PATH = RESEARCH / "O1C0153_PROOF_RECEIPT_STREAM_PREDICTIONS_20260722.jsonl"
PREFLIGHT_PATH = RESEARCH / "O1C0153_PROOF_RECEIPT_STREAM_PREFLIGHT_20260722.json"
PROOF_REUSE_EVIDENCE = (
    RESEARCH / "O1C0150_PERSISTENT_M244_REUSE_Q0_RESULT_20260722.json"
)
EXPECTED_PROOF_REUSE_EVIDENCE_SHA256 = (
    "73529437e2a77ae9a1f15638e8e6589f923dece2e5ca3295463d6b24590892c6"
)

QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
HEADER_SCHEMAS = {
    "o1-256-cadical-core-shrinker-header-v1",
    "o1-256-cadical-dual-order-core-shrinker-header-v1",
    "o1-256-cadical-live-adaptive-core-shrinker-header-v1",
}
FOOTER_SCHEMA = "o1-256-cadical-core-shrinker-footer-v1"
CORPUS_SCHEMA = "o1c0153-frozen-proof-receipt-corpus-v1"
RESULT_SCHEMA = "o1c0153-causal-proof-cost-stream-result-v1"
PREDICTION_SCHEMA = "o1c0153-causal-proof-cost-prediction-v1"
CHECKPOINT_SCHEMA = "o1c0153-proof-cost-o1-checkpoint-v1"
PREFLIGHT_SCHEMA = "o1c0153-proof-receipt-stream-preflight-envelope-v1"
KEY_BITS = 256
MASK_HEX_LENGTH = KEY_BITS // 4
HARMONICS = 8
BLOCK_VALUES = (0, 1, 2, 4, 8, 16, 32, 64, 128)
TARGET_FIELD = "delta_propagations"
TARGET_TRANSFORM = "log1p"
MODEL_SEED = 0x4F314330313533
MAX_EPOCHS = 48
MIN_EPOCHS = 8
EARLY_STOPPING_PATIENCE = 10
LEARNING_RATE = 1.5e-3
WEIGHT_DECAY = 1e-4
CHUNK_TOKENS = 64
GRADIENT_CLIP = 1.0
RSS_BUDGET_BYTES = 1_000_000_000
MIN_SYSTEM_MEMORY_FREE_PERCENT = 30
MAX_CONCURRENT_NATIVE_EXACT_PROCESSES = 4
MAX_CONCURRENT_NATIVE_EXACT_CPU_PERCENT = 400.0
RIDGE_ALPHAS = (1e-3, 1e-2, 1e-1, 1.0, 10.0, 100.0)
EWMA_ALPHAS = (0.05, 0.1, 0.2, 0.4, 0.8)


class ReceiptStreamError(RuntimeError):
    """The corpus, causal contract, or experiment output is invalid."""


@dataclasses.dataclass(frozen=True)
class SourceSpec:
    source_id: str
    split: str
    original_name: str
    lineage_ordinal: int
    proof_context: str = "unassisted"


SOURCE_SPECS = (
    SourceSpec(
        "o1c0120_recursive",
        "train",
        "O1C0120_FULL256_RECURSIVE_CORE_DISTILLATION_RESULT_20260722_TIMEOUT_PARTIAL.jsonl",
        120,
    ),
    SourceSpec(
        "o1c0126_byte_forward",
        "train",
        "O1C0126_BYTE_FORWARD_20260722_LIVE.jsonl",
        126,
    ),
    SourceSpec(
        "o1c0126_core_hash_q0",
        "train",
        "O1C0126_CORE_HASH_20260722_LIVE.jsonl",
        126,
    ),
    SourceSpec(
        "o1c0126_word_bitplane_q0",
        "train",
        "O1C0126_WORD_BITPLANE_20260722_LIVE.jsonl",
        126,
    ),
    SourceSpec(
        "o1c0127_core_hash",
        "train",
        "O1C0127_CORE_HASH_20260722_LIVE.jsonl",
        127,
    ),
    SourceSpec(
        "o1c0127_word_bitplane",
        "train",
        "O1C0127_WORD_BITPLANE_20260722_LIVE.jsonl",
        127,
    ),
    SourceSpec(
        "o1c0130_living_paid_arm",
        "development",
        "O1C0130_LIVING_ORDER_PAID_ARM_20260722_LIVE.jsonl",
        130,
    ),
    SourceSpec(
        "o1c0131_p034",
        "development",
        "O1C0131_P034_20260722_LIVE.jsonl",
        131,
    ),
    SourceSpec(
        "o1c0131_p110",
        "development",
        "O1C0131_P110_20260722_LIVE.jsonl",
        131,
    ),
    SourceSpec(
        "o1c0131_p159",
        "development",
        "O1C0131_P159_20260722_LIVE.jsonl",
        131,
    ),
    SourceSpec(
        "o1c0131_p244",
        "development",
        "O1C0131_P244_20260722_LIVE.jsonl",
        131,
    ),
    SourceSpec(
        "o1c0136_adaptive_square",
        "test",
        "O1C0136_ADAPTIVE_CONTRAST_SQUARE_20260722_LIVE.jsonl",
        136,
    ),
    SourceSpec(
        "o1c0142_sealed_q0",
        "late_diagnostic",
        "O1C0142_P110_P244_Q0_20260722_LIVE.jsonl",
        142,
    ),
    SourceSpec(
        "o1c0144_sealed_q0",
        "late_diagnostic",
        "O1C0144_P034_P244_Q0_20260722_LIVE.jsonl",
        144,
    ),
    SourceSpec(
        "o1c0146_sealed_q0",
        "late_diagnostic",
        "O1C0146_P034_P110_P244_Q0_20260722_LIVE.jsonl",
        146,
    ),
    SourceSpec(
        "o1c0148_sealed_q0",
        "late_diagnostic",
        "O1C0148_RECURSIVE_M244_Q0_20260722_LIVE.jsonl",
        148,
    ),
    SourceSpec(
        "o1c0150_injected_m244_q0",
        "late_diagnostic",
        "O1C0150_PERSISTENT_M244_REUSE_Q0_20260722_LIVE.jsonl",
        150,
        "injected_exact_core",
    ),
)


@dataclasses.dataclass(frozen=True)
class QueryRecord:
    source_id: str
    split: str
    ordinal: int
    phase: str
    block_size: int
    initial_width: int
    active_width_before: int
    conflict_limit: int
    attempted_mask: int
    query_mask: int
    result_mask: int
    status: int
    accepted: bool
    result_width: int
    active_width_after: int
    delta_conflicts: int
    delta_decisions: int
    delta_propagations: int
    wall_microseconds: int
    initial_mask: int
    proof_context: str
    reasserts_known_core: bool

    @property
    def target(self) -> float:
        return math.log1p(self.delta_propagations)

    @property
    def wall_target(self) -> float:
        return math.log1p(self.wall_microseconds)


@dataclasses.dataclass(frozen=True)
class ReceiptSource:
    spec: SourceSpec
    snapshot_sha256: str
    header: Mapping[str, Any]
    records: tuple[QueryRecord, ...]
    events: np.ndarray
    addresses: np.ndarray
    update_mask: np.ndarray
    proposal_mask: np.ndarray
    token_targets: np.ndarray


@dataclasses.dataclass(frozen=True)
class Normalizer:
    mean: np.ndarray
    scale: np.ndarray

    def apply(self, values: np.ndarray) -> np.ndarray:
        return ((values - self.mean) / self.scale).astype(np.float32, copy=False)

    def describe(self) -> dict[str, Any]:
        payload = (
            self.mean.astype("<f4", copy=False).tobytes()
            + self.scale.astype("<f4", copy=False).tobytes()
        )
        return {
            "mean": self.mean.tolist(),
            "scale": self.scale.tolist(),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def strict_object(raw: bytes, label: str) -> Mapping[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ReceiptStreamError(f"duplicate JSON key in {label}: {key}")
            result[key] = value
        return result

    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=reject_duplicates)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ReceiptStreamError(f"invalid JSON object in {label}") from error
    if not isinstance(value, dict):
        raise ReceiptStreamError(f"non-object JSON row in {label}")
    return value


def require_int(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ReceiptStreamError(f"invalid integer {label}")
    return value


def decode_mask(value: object, label: str) -> int:
    if (
        not isinstance(value, str)
        or len(value) != MASK_HEX_LENGTH
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ReceiptStreamError(f"invalid 256-bit mask {label}")
    result = 0
    for byte_index, byte in enumerate(bytes.fromhex(value)):
        result |= byte << (8 * byte_index)
    return result


def atomic_create(path: Path, payload: bytes, *, read_only: bool = False) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    digest = sha256_bytes(payload)
    if path.exists():
        if not path.is_file() or sha256_path(path) != digest:
            raise ReceiptStreamError(f"refusing to replace existing artifact: {path}")
        return digest
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            if sha256_path(path) != digest:
                raise ReceiptStreamError(f"artifact raced with different bytes: {path}")
        if read_only:
            path.chmod(0o444)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)
    return digest


def load_module(path: Path) -> ModuleType:
    name = f"o1c0153_stream_core_{sha256_path(path)[:16]}"
    specification = importlib.util.spec_from_file_location(name, path)
    if specification is None or specification.loader is None:
        raise ReceiptStreamError(f"cannot import O1 core: {path}")
    module = importlib.util.module_from_spec(specification)
    sys.modules[name] = module
    specification.loader.exec_module(module)
    return module


def complete_jsonl_prefix(path: Path) -> bytes:
    payload = path.read_bytes()
    end = payload.rfind(b"\n") + 1
    if end == 0:
        raise ReceiptStreamError(f"source has no complete JSONL row: {path}")
    return payload[:end]


def validate_jsonl_rows(payload: bytes, label: str) -> tuple[Mapping[str, Any], ...]:
    rows = tuple(
        strict_object(raw, f"{label}:line-{index + 1}")
        for index, raw in enumerate(payload.splitlines())
    )
    if not rows:
        raise ReceiptStreamError(f"empty receipt source: {label}")
    if rows[0].get("schema") not in HEADER_SCHEMAS:
        raise ReceiptStreamError(f"first row is not a supported header: {label}")
    headers = sum(row.get("schema") in HEADER_SCHEMAS for row in rows)
    if headers != 1:
        raise ReceiptStreamError(
            f"receipt source must contain exactly one header: {label}"
        )
    for row in rows[1:]:
        if row.get("schema") not in {QUERY_SCHEMA, FOOTER_SCHEMA}:
            raise ReceiptStreamError(f"unsupported receipt schema in {label}")
    return rows


def freeze_corpus() -> Mapping[str, Any]:
    if CORPUS_MANIFEST.exists():
        return load_corpus_manifest()
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    receipts: list[dict[str, Any]] = []
    for spec in SOURCE_SPECS:
        original = RESEARCH / spec.original_name
        if not original.is_file() or original.is_symlink():
            raise ReceiptStreamError(f"required receipt source unavailable: {original}")
        source_stat = original.stat()
        payload = complete_jsonl_prefix(original)
        rows = validate_jsonl_rows(payload, spec.original_name)
        query_rows = sum(row.get("schema") == QUERY_SCHEMA for row in rows)
        if query_rows < 1:
            raise ReceiptStreamError(f"source has no honest query label: {original}")
        snapshot = CORPUS_DIR / spec.original_name
        snapshot_sha256 = atomic_create(snapshot, payload, read_only=True)
        receipts.append(
            {
                "source_id": spec.source_id,
                "split": spec.split,
                "lineage_ordinal": spec.lineage_ordinal,
                "proof_context": spec.proof_context,
                "original_path": str(original.relative_to(ROOT)),
                "snapshot_path": str(snapshot.relative_to(ROOT)),
                "snapshot_sha256": snapshot_sha256,
                "complete_prefix_bytes": len(payload),
                "complete_rows": len(rows),
                "query_rows": query_rows,
                "original_observed_size": source_stat.st_size,
                "original_device": source_stat.st_dev,
                "original_inode": source_stat.st_ino,
            }
        )
    split_ordinals: dict[str, list[int]] = {}
    for row in receipts:
        split_ordinals.setdefault(str(row["split"]), []).append(
            int(row["lineage_ordinal"])
        )
    if max(split_ordinals["train"]) >= min(split_ordinals["development"]):
        raise ReceiptStreamError("train/development lineage chronology overlaps")
    if max(split_ordinals["development"]) >= min(split_ordinals["test"]):
        raise ReceiptStreamError("development/test lineage chronology overlaps")
    if max(split_ordinals["test"]) >= min(split_ordinals["late_diagnostic"]):
        raise ReceiptStreamError("test/late lineage chronology overlaps")
    manifest: dict[str, Any] = {
        "schema": CORPUS_SCHEMA,
        "frozen_at": now(),
        "target": {
            "field": TARGET_FIELD,
            "transform": TARGET_TRANSFORM,
            "meaning": "public exact-solver propagation work for the proposed query",
        },
        "split_contract": {
            "unit": "entire solver source/process",
            "chronology": "O1C attempt-lineage ordinal",
            "source_disjoint": True,
            "no_query_from_a_source_crosses_splits": True,
            "late_diagnostic_not_used_for_model_or_hyperparameter_selection": True,
        },
        "sources": receipts,
    }
    manifest["payload_sha256"] = sha256_bytes(canonical_bytes(manifest))
    atomic_create(
        CORPUS_MANIFEST,
        json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False).encode("ascii")
        + b"\n",
        read_only=True,
    )
    return manifest


def load_corpus_manifest() -> Mapping[str, Any]:
    manifest = strict_object(CORPUS_MANIFEST.read_bytes(), str(CORPUS_MANIFEST))
    if manifest.get("schema") != CORPUS_SCHEMA:
        raise ReceiptStreamError("corpus manifest schema differs")
    sources = manifest.get("sources")
    if not isinstance(sources, list) or len(sources) != len(SOURCE_SPECS):
        raise ReceiptStreamError("corpus manifest source population differs")
    expected = {spec.source_id: spec for spec in SOURCE_SPECS}
    seen: set[str] = set()
    for row in sources:
        if not isinstance(row, dict):
            raise ReceiptStreamError("corpus manifest source row is not an object")
        source_id = row.get("source_id")
        if source_id not in expected or source_id in seen:
            raise ReceiptStreamError("corpus manifest source identity differs")
        seen.add(str(source_id))
        spec = expected[str(source_id)]
        if (
            row.get("split") != spec.split
            or row.get("proof_context") != spec.proof_context
            or row.get("original_path")
            != str((RESEARCH / spec.original_name).relative_to(ROOT))
        ):
            raise ReceiptStreamError("corpus manifest source contract differs")
        snapshot = ROOT / str(row.get("snapshot_path"))
        if not snapshot.is_file() or sha256_path(snapshot) != row.get(
            "snapshot_sha256"
        ):
            raise ReceiptStreamError(f"frozen snapshot hash differs: {snapshot}")
    payload = dict(manifest)
    expected_payload_hash = payload.pop("payload_sha256", None)
    if expected_payload_hash != sha256_bytes(canonical_bytes(payload)):
        raise ReceiptStreamError("corpus manifest payload seal differs")
    return manifest


def mask_fourier(mask: int) -> list[float]:
    result: list[float] = []
    for harmonic in range(1, HARMONICS + 1):
        real = 0.0
        imaginary = 0.0
        for coordinate in range(KEY_BITS):
            if mask >> coordinate & 1:
                angle = math.tau * harmonic * coordinate / 257.0
                real += math.cos(angle)
                imaginary += math.sin(angle)
        result.extend((real / KEY_BITS, imaginary / KEY_BITS))
    return result


FOURIER_NAMES = tuple(
    name
    for harmonic in range(1, HARMONICS + 1)
    for name in (f"h{harmonic}_real", f"h{harmonic}_imag")
)
EVENT_FEATURE_NAMES = (
    "token_proposal",
    "token_receipt",
    "phase_core_feed",
    "phase_chunk_deletion",
    *(f"block_{value}" for value in BLOCK_VALUES),
    "query_ordinal_fraction",
    "query_width_fraction",
    "active_width_before_fraction",
    "initial_width_fraction",
    "attempted_width_fraction",
    "conflict_limit_log_fraction",
    "proven_core_available",
    "proof_context_persistent_exact_core_available",
    "proof_context_injected_exact_core",
    "proposal_reasserts_known_exact_core",
    "status_unknown",
    "status_sat",
    "status_unsat",
    "receipt_accepted",
    "receipt_result_width_fraction",
    "receipt_active_width_after_fraction",
    "receipt_log_conflicts_fraction",
    "receipt_log_decisions_fraction",
    "receipt_log_propagations_fraction",
    "receipt_log_wall_fraction",
    *(f"attempted_{name}" for name in FOURIER_NAMES),
    *(f"query_{name}" for name in FOURIER_NAMES),
    *(f"result_{name}" for name in FOURIER_NAMES),
    *(f"initial_{name}" for name in FOURIER_NAMES),
)
ADDRESS_FEATURE_NAMES = (
    "phase_core_feed",
    "phase_chunk_deletion",
    *(f"block_{value}" for value in BLOCK_VALUES),
    *(f"attempted_{name}" for name in FOURIER_NAMES),
    *(f"query_{name}" for name in FOURIER_NAMES),
)


def proposal_prefix(record: QueryRecord) -> list[float]:
    block = record.block_size
    if block not in BLOCK_VALUES:
        raise ReceiptStreamError(f"unsupported block size: {block}")
    return [
        float(record.phase == "core_feed"),
        float(record.phase == "chunk_deletion"),
        *(float(block == value) for value in BLOCK_VALUES),
        record.ordinal / 512.0,
        record.query_mask.bit_count() / KEY_BITS,
        record.active_width_before / KEY_BITS,
        record.initial_width / KEY_BITS,
        record.attempted_mask.bit_count() / KEY_BITS,
        math.log1p(record.conflict_limit) / 16.0,
        float(record.proof_context != "unassisted"),
        float(record.proof_context == "persistent_exact_core_available"),
        float(record.proof_context == "injected_exact_core"),
        float(record.reasserts_known_core),
    ]


def event_features(record: QueryRecord, *, receipt: bool) -> np.ndarray:
    status = record.status if receipt else -1
    values = [
        float(not receipt),
        float(receipt),
        *proposal_prefix(record),
        float(status == 0),
        float(status == 10),
        float(status == 20),
        float(receipt and record.accepted),
        record.result_width / KEY_BITS if receipt else 0.0,
        record.active_width_after / KEY_BITS if receipt else 0.0,
        math.log1p(record.delta_conflicts) / 16.0 if receipt else 0.0,
        math.log1p(record.delta_decisions) / 16.0 if receipt else 0.0,
        math.log1p(record.delta_propagations) / 24.0 if receipt else 0.0,
        math.log1p(record.wall_microseconds) / 24.0 if receipt else 0.0,
        *mask_fourier(record.attempted_mask),
        *mask_fourier(record.query_mask),
        *mask_fourier(record.result_mask if receipt else 0),
        *mask_fourier(record.initial_mask),
    ]
    if len(values) != len(EVENT_FEATURE_NAMES):
        raise AssertionError("event feature width differs")
    return np.asarray(values, dtype=np.float32)


def address_features(record: QueryRecord) -> np.ndarray:
    block = record.block_size
    values = [
        float(record.phase == "core_feed"),
        float(record.phase == "chunk_deletion"),
        *(float(block == value) for value in BLOCK_VALUES),
        *mask_fourier(record.attempted_mask),
        *mask_fourier(record.query_mask),
    ]
    if len(values) != len(ADDRESS_FEATURE_NAMES):
        raise AssertionError("address feature width differs")
    return np.asarray(values, dtype=np.float32)


def parse_source(
    spec: SourceSpec, snapshot: Path, snapshot_sha256: str
) -> ReceiptSource:
    payload = snapshot.read_bytes()
    if sha256_bytes(payload) != snapshot_sha256:
        raise ReceiptStreamError(f"snapshot changed: {snapshot}")
    rows = validate_jsonl_rows(payload, spec.source_id)
    header = rows[0]
    initial_width = require_int(header.get("initial_width"), "header.initial_width")
    initial_mask = decode_mask(header.get("initial_mask_hex"), "header.initial_mask")
    if initial_mask.bit_count() != initial_width:
        raise ReceiptStreamError(f"initial mask width differs: {spec.source_id}")
    conflict_limit = require_int(
        header.get("conflict_limit_per_query"), "header.conflict_limit", minimum=1
    )
    active_mask = initial_mask
    known_exact_core: int | None = (
        initial_mask if spec.proof_context == "injected_exact_core" else None
    )
    records: list[QueryRecord] = []
    expected_ordinal = 0
    for row in rows[1:]:
        if row.get("schema") == FOOTER_SCHEMA:
            continue
        ordinal = require_int(row.get("query_ordinal"), "query.query_ordinal")
        if ordinal != expected_ordinal:
            raise ReceiptStreamError(
                f"non-contiguous query ordinal in {spec.source_id}: {ordinal}"
            )
        expected_ordinal += 1
        phase = row.get("phase")
        if phase not in {"core_feed", "chunk_deletion"}:
            raise ReceiptStreamError(f"unsupported query phase in {spec.source_id}")
        raw_block = row.get("block_size")
        block_size = 0 if raw_block is None else require_int(raw_block, "block_size", 1)
        attempted_mask = decode_mask(
            row.get("attempted_drop_mask_hex"), "query.attempted_mask"
        )
        query_mask = decode_mask(row.get("query_mask_hex"), "query.query_mask")
        result_mask = decode_mask(row.get("result_core_mask_hex"), "query.result_mask")
        query_width = require_int(row.get("query_width"), "query.query_width")
        result_width = require_int(row.get("result_core_width"), "query.result_width")
        status = require_int(row.get("status"), "query.status")
        accepted = row.get("accepted")
        if not isinstance(accepted, bool) or status not in {0, 10, 20}:
            raise ReceiptStreamError(f"invalid solver outcome in {spec.source_id}")
        if query_mask.bit_count() != query_width:
            raise ReceiptStreamError(f"query mask width differs in {spec.source_id}")
        if result_mask.bit_count() != result_width:
            raise ReceiptStreamError(f"result mask width differs in {spec.source_id}")
        if attempted_mask & query_mask or attempted_mask | query_mask != active_mask:
            raise ReceiptStreamError(
                f"proposal masks do not partition prior active mask in {spec.source_id}"
            )
        if status == 20 and result_mask & ~query_mask:
            raise ReceiptStreamError(f"exact core escapes query in {spec.source_id}")
        if status != 20 and result_mask != 0:
            raise ReceiptStreamError(
                f"non-UNSAT query reports an exact core in {spec.source_id}"
            )
        next_active = result_mask if accepted else active_mask
        active_width_after = require_int(
            row.get("active_width_after"), "query.active_width_after"
        )
        if next_active.bit_count() != active_width_after:
            raise ReceiptStreamError(
                f"post-query active width differs in {spec.source_id}"
            )
        if accepted and status != 20:
            raise ReceiptStreamError(
                f"non-UNSAT query was accepted in {spec.source_id}"
            )
        proof_context = (
            spec.proof_context
            if spec.proof_context == "injected_exact_core"
            else (
                "persistent_exact_core_available"
                if known_exact_core is not None
                else "unassisted"
            )
        )
        if proof_context not in {
            "unassisted",
            "persistent_exact_core_available",
            "injected_exact_core",
        }:
            raise ReceiptStreamError(
                f"unsupported proof context in {spec.source_id}: {proof_context}"
            )
        record = QueryRecord(
            source_id=spec.source_id,
            split=spec.split,
            ordinal=ordinal,
            phase=str(phase),
            block_size=block_size,
            initial_width=initial_width,
            active_width_before=active_mask.bit_count(),
            conflict_limit=conflict_limit,
            attempted_mask=attempted_mask,
            query_mask=query_mask,
            result_mask=result_mask,
            status=status,
            accepted=accepted,
            result_width=result_width,
            active_width_after=active_width_after,
            delta_conflicts=require_int(
                row.get("delta_conflicts"), "query.delta_conflicts"
            ),
            delta_decisions=require_int(
                row.get("delta_decisions"), "query.delta_decisions"
            ),
            delta_propagations=require_int(
                row.get("delta_propagations"), "query.delta_propagations"
            ),
            wall_microseconds=require_int(
                row.get("wall_microseconds"), "query.wall_microseconds"
            ),
            initial_mask=initial_mask,
            proof_context=proof_context,
            reasserts_known_core=(
                known_exact_core is not None and query_mask == known_exact_core
            ),
        )
        records.append(record)
        if status == 20:
            known_exact_core = result_mask
        active_mask = next_active
    if not records:
        raise ReceiptStreamError(f"source contains no query records: {spec.source_id}")
    events: list[np.ndarray] = []
    addresses: list[np.ndarray] = []
    update_mask: list[bool] = []
    proposal_mask: list[bool] = []
    token_targets: list[float] = []
    for record in records:
        address = address_features(record)
        events.extend(
            (
                event_features(record, receipt=False),
                event_features(record, receipt=True),
            )
        )
        addresses.extend((address, address.copy()))
        update_mask.extend((False, True))
        proposal_mask.extend((True, False))
        token_targets.extend((record.target, math.nan))
    return ReceiptSource(
        spec=spec,
        snapshot_sha256=snapshot_sha256,
        header=header,
        records=tuple(records),
        events=np.stack(events),
        addresses=np.stack(addresses),
        update_mask=np.asarray(update_mask, dtype=np.bool_),
        proposal_mask=np.asarray(proposal_mask, dtype=np.bool_),
        token_targets=np.asarray(token_targets, dtype=np.float32),
    )


def load_sources(manifest: Mapping[str, Any]) -> tuple[ReceiptSource, ...]:
    manifest_rows = {
        str(row["source_id"]): row
        for row in manifest["sources"]  # type: ignore[index]
    }
    result: list[ReceiptSource] = []
    for spec in SOURCE_SPECS:
        row = manifest_rows[spec.source_id]
        snapshot = ROOT / str(row["snapshot_path"])
        result.append(parse_source(spec, snapshot, str(row["snapshot_sha256"])))
    split_sources: dict[str, set[str]] = {}
    for source in result:
        split_sources.setdefault(source.spec.split, set()).add(source.spec.source_id)
    populations = list(split_sources.values())
    for left in range(len(populations)):
        for right in range(left + 1, len(populations)):
            if populations[left] & populations[right]:
                raise ReceiptStreamError("source identity crosses split boundary")
    validate_proof_reuse_evidence(result)
    return tuple(result)


def validate_proof_reuse_evidence(
    sources: Sequence[ReceiptSource],
) -> dict[str, Any]:
    if (
        not PROOF_REUSE_EVIDENCE.is_file()
        or sha256_path(PROOF_REUSE_EVIDENCE) != EXPECTED_PROOF_REUSE_EVIDENCE_SHA256
    ):
        raise ReceiptStreamError("sealed O1C0150 proof-reuse evidence hash differs")
    evidence = strict_object(
        PROOF_REUSE_EVIDENCE.read_bytes(), str(PROOF_REUSE_EVIDENCE)
    )
    if (
        evidence.get("schema") != "o1c0150-persistent-m244-reuse-q0-result-v1"
        or evidence.get("status") != 20
        or evidence.get("same_m244_confirmed") is not True
    ):
        raise ReceiptStreamError("sealed O1C0150 proof-reuse evidence contract differs")
    claim = evidence.get("claim_boundary")
    if (
        not isinstance(claim, dict)
        or claim.get("target_or_reveal_consumed") is not False
    ):
        raise ReceiptStreamError(
            "O1C0150 proof-reuse evidence consumed a forbidden input"
        )
    injected = next(
        source
        for source in sources
        if source.spec.source_id == "o1c0150_injected_m244_q0"
    )
    artifacts = evidence.get("artifacts")
    if (
        not isinstance(artifacts, dict)
        or artifacts.get("transcript_sha256") != injected.snapshot_sha256
    ):
        raise ReceiptStreamError(
            "O1C0150 evidence does not seal the injected transcript"
        )
    snapshot = CORPUS_DIR / injected.spec.original_name
    query_rows = validate_jsonl_rows(snapshot.read_bytes(), "o1c0150 injected snapshot")
    if len(query_rows) != 2 or canonical_bytes(query_rows[1]) != canonical_bytes(
        evidence.get("query")
    ):
        raise ReceiptStreamError(
            "O1C0150 evidence query differs from frozen transcript"
        )
    return {
        "path": str(PROOF_REUSE_EVIDENCE.relative_to(ROOT)),
        "sha256": EXPECTED_PROOF_REUSE_EVIDENCE_SHA256,
        "transcript_sha256": injected.snapshot_sha256,
        "injected_clause_sha256": artifacts.get("injected_clause_sha256"),
    }


def fit_normalizer(values: np.ndarray) -> Normalizer:
    mean = values.mean(axis=0, dtype=np.float64).astype(np.float32)
    scale = values.std(axis=0, dtype=np.float64).astype(np.float32)
    scale = np.where(scale < 1e-5, 1.0, scale).astype(np.float32)
    return Normalizer(mean=mean, scale=scale)


def split_sources(
    sources: Sequence[ReceiptSource], split: str
) -> tuple[ReceiptSource, ...]:
    result = tuple(source for source in sources if source.spec.split == split)
    if not result:
        raise ReceiptStreamError(f"empty source split: {split}")
    return result


class ProofCostO1(nn.Module):
    def __init__(self, core_module: ModuleType) -> None:
        super().__init__()
        self.config = core_module.O1StreamingCoreConfig(
            event_dimension=len(EVENT_FEATURE_NAMES),
            address_dimension=len(ADDRESS_FEATURE_NAMES),
            model_dimension=32,
            heads=2,
            head_dimension=8,
            holographic_slots=2,
            feedforward_dimension=64,
            seed=MODEL_SEED,
        )
        self.core = core_module.StreamingSelectiveHolographicCore(self.config)
        hidden = nn.Linear(self.config.model_dimension, 24)
        output = nn.Linear(24, 1)
        self.head = nn.Sequential(hidden, nn.GELU(), output)
        with torch.random.fork_rng(devices=[]):
            torch.manual_seed(MODEL_SEED ^ 0xC057)
            nn.init.xavier_uniform_(hidden.weight, gain=0.5)
            nn.init.zeros_(hidden.bias)
            nn.init.zeros_(output.weight)
            nn.init.zeros_(output.bias)

    def forward(
        self,
        events: Tensor,
        addresses: Tensor,
        update_mask: Tensor,
        state: Any | None,
    ) -> tuple[Tensor, Any]:
        encoded, next_state = self.core(events, addresses, update_mask, state)
        return self.head(encoded).squeeze(-1), next_state


def tensor_source(
    source: ReceiptSource,
    event_normalizer: Normalizer,
    address_normalizer: Normalizer,
    target_mean: float,
    target_scale: float,
    device: torch.device,
) -> tuple[Tensor, Tensor, Tensor, Tensor, Tensor]:
    events = torch.from_numpy(event_normalizer.apply(source.events))[None].to(device)
    addresses = torch.from_numpy(address_normalizer.apply(source.addresses))[None].to(
        device
    )
    updates = torch.from_numpy(source.update_mask)[None].to(device)
    proposals = torch.from_numpy(source.proposal_mask)[None].to(device)
    targets = torch.from_numpy(
        np.nan_to_num(
            (source.token_targets - target_mean) / target_scale,
            nan=0.0,
        ).astype(np.float32)
    )[None].to(device)
    return events, addresses, updates, proposals, targets


def train_epoch(
    model: ProofCostO1,
    optimizer: torch.optim.Optimizer,
    sources: Sequence[ReceiptSource],
    event_normalizer: Normalizer,
    address_normalizer: Normalizer,
    target_mean: float,
    target_scale: float,
    device: torch.device,
) -> float:
    model.train()
    weighted_loss = 0.0
    observations = 0
    for source in sources:
        events, addresses, updates, proposals, targets = tensor_source(
            source,
            event_normalizer,
            address_normalizer,
            target_mean,
            target_scale,
            device,
        )
        state = None
        for start in range(0, events.shape[1], CHUNK_TOKENS):
            stop = min(start + CHUNK_TOKENS, events.shape[1])
            optimizer.zero_grad(set_to_none=True)
            predictions, state = model(
                events[:, start:stop],
                addresses[:, start:stop],
                updates[:, start:stop],
                state,
            )
            selection = proposals[:, start:stop]
            count = int(selection.sum())
            if count:
                loss = F.smooth_l1_loss(
                    predictions[selection], targets[:, start:stop][selection], beta=0.5
                )
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), GRADIENT_CLIP)
                optimizer.step()
                weighted_loss += float(loss.detach()) * count
                observations += count
            state = state.detached()
    if observations < 1:
        raise ReceiptStreamError("training epoch contained no proposal labels")
    return weighted_loss / observations


def predict_o1(
    model: ProofCostO1,
    sources: Sequence[ReceiptSource],
    event_normalizer: Normalizer,
    address_normalizer: Normalizer,
    target_mean: float,
    target_scale: float,
    device: torch.device,
) -> dict[str, np.ndarray]:
    model.eval()
    result: dict[str, np.ndarray] = {}
    with torch.inference_mode():
        for source in sources:
            events, addresses, updates, proposals, _targets = tensor_source(
                source,
                event_normalizer,
                address_normalizer,
                target_mean,
                target_scale,
                device,
            )
            state = None
            predictions: list[Tensor] = []
            for start in range(0, events.shape[1], CHUNK_TOKENS):
                stop = min(start + CHUNK_TOKENS, events.shape[1])
                output, state = model(
                    events[:, start:stop],
                    addresses[:, start:stop],
                    updates[:, start:stop],
                    state,
                )
                selection = proposals[:, start:stop]
                predictions.append(output[selection].detach().cpu())
            normalized = torch.cat(predictions).numpy()
            result[source.spec.source_id] = normalized * target_scale + target_mean
    return result


def concatenate_targets(sources: Sequence[ReceiptSource]) -> np.ndarray:
    return np.asarray(
        [record.target for source in sources for record in source.records],
        dtype=np.float64,
    )


def proposal_matrix(sources: Sequence[ReceiptSource]) -> np.ndarray:
    return np.stack(
        [
            source.events[index]
            for source in sources
            for index in np.flatnonzero(source.proposal_mask)
        ]
    ).astype(np.float64)


def fit_ridge(
    train_sources: Sequence[ReceiptSource],
    development_sources: Sequence[ReceiptSource],
) -> dict[str, Any]:
    train_x = proposal_matrix(train_sources)
    train_y = concatenate_targets(train_sources)
    development_x = proposal_matrix(development_sources)
    development_y = concatenate_targets(development_sources)
    mean = train_x.mean(axis=0)
    scale = train_x.std(axis=0)
    scale[scale < 1e-8] = 1.0
    train_standard = (train_x - mean) / scale
    development_standard = (development_x - mean) / scale
    train_design = np.column_stack((np.ones(len(train_standard)), train_standard))
    development_design = np.column_stack(
        (np.ones(len(development_standard)), development_standard)
    )
    # This matrix is tiny, but the macOS Accelerate GEMM path used by NumPy
    # 2.3 can emit spurious overflow warnings under heavy concurrent native
    # load.  Explicit finite reductions are deterministic and avoid that path.
    gram = np.einsum("ni,nj->ij", train_design, train_design, optimize=False)
    right_hand_side = np.einsum("ni,n->i", train_design, train_y, optimize=False)
    best: dict[str, Any] | None = None
    for alpha in RIDGE_ALPHAS:
        penalty = np.eye(train_design.shape[1], dtype=np.float64) * alpha
        penalty[0, 0] = 0.0
        coefficients = np.linalg.solve(
            gram + penalty,
            right_hand_side,
        )
        if not np.isfinite(coefficients).all():
            raise ReceiptStreamError("ridge fit produced non-finite coefficients")
        prediction = np.einsum(
            "ni,i->n", development_design, coefficients, optimize=False
        )
        mae = float(np.mean(np.abs(prediction - development_y)))
        candidate = {
            "alpha": alpha,
            "coefficients": coefficients,
            "mean": mean,
            "scale": scale,
            "development_mae": mae,
        }
        if best is None or (mae, alpha) < (best["development_mae"], best["alpha"]):
            best = candidate
    if best is None:  # pragma: no cover
        raise AssertionError("ridge grid was empty")
    return best


def predict_ridge(
    model: Mapping[str, Any], sources: Sequence[ReceiptSource]
) -> dict[str, np.ndarray]:
    result: dict[str, np.ndarray] = {}
    coefficients = model["coefficients"]
    mean = model["mean"]
    scale = model["scale"]
    for source in sources:
        matrix = proposal_matrix((source,))
        standard = (matrix - mean) / scale
        design = np.column_stack((np.ones(len(standard)), standard))
        result[source.spec.source_id] = np.einsum(
            "ni,i->n", design, coefficients, optimize=False
        )
    return result


def fit_ewma(
    train_sources: Sequence[ReceiptSource],
    development_sources: Sequence[ReceiptSource],
) -> dict[str, float]:
    initial = float(concatenate_targets(train_sources).mean())
    best: dict[str, float] | None = None
    for alpha in EWMA_ALPHAS:
        errors: list[float] = []
        for source in development_sources:
            state = initial
            for record in source.records:
                errors.append(abs(state - record.target))
                state = (1.0 - alpha) * state + alpha * record.target
        mae = float(np.mean(errors))
        candidate = {"alpha": alpha, "initial": initial, "development_mae": mae}
        if best is None or (mae, alpha) < (best["development_mae"], best["alpha"]):
            best = candidate
    if best is None:  # pragma: no cover
        raise AssertionError("EWMA grid was empty")
    return best


def predict_ewma(
    model: Mapping[str, float], sources: Sequence[ReceiptSource]
) -> dict[str, np.ndarray]:
    result: dict[str, np.ndarray] = {}
    alpha = model["alpha"]
    initial = model["initial"]
    for source in sources:
        state = initial
        predictions: list[float] = []
        for record in source.records:
            predictions.append(state)
            state = (1.0 - alpha) * state + alpha * record.target
        result[source.spec.source_id] = np.asarray(predictions, dtype=np.float64)
    return result


def predict_constant(
    value: float, sources: Sequence[ReceiptSource]
) -> dict[str, np.ndarray]:
    return {
        source.spec.source_id: np.full(len(source.records), value, dtype=np.float64)
        for source in sources
    }


def flatten_predictions(
    predictions: Mapping[str, np.ndarray], sources: Sequence[ReceiptSource]
) -> np.ndarray:
    values: list[np.ndarray] = []
    for source in sources:
        prediction = predictions[source.spec.source_id]
        if (
            prediction.shape != (len(source.records),)
            or not np.isfinite(prediction).all()
        ):
            raise ReceiptStreamError(
                f"invalid prediction vector for {source.spec.source_id}"
            )
        values.append(prediction.astype(np.float64, copy=False))
    return np.concatenate(values)


def average_ranks(values: np.ndarray) -> np.ndarray:
    order = np.argsort(values, kind="mergesort")
    ranks = np.empty(len(values), dtype=np.float64)
    start = 0
    while start < len(values):
        stop = start + 1
        while stop < len(values) and values[order[stop]] == values[order[start]]:
            stop += 1
        ranks[order[start:stop]] = 0.5 * (start + stop - 1) + 1.0
        start = stop
    return ranks


def correlation(left: np.ndarray, right: np.ndarray) -> float | None:
    if len(left) < 2 or float(left.std()) == 0.0 or float(right.std()) == 0.0:
        return None
    value = float(np.corrcoef(left, right)[0, 1])
    return value if math.isfinite(value) else None


def metric_summary(target: np.ndarray, prediction: np.ndarray) -> dict[str, Any]:
    if target.shape != prediction.shape or target.size < 1:
        raise ReceiptStreamError("metric population differs")
    error = prediction - target
    absolute = np.abs(error)
    return {
        "rows": int(target.size),
        "mae_log1p_propagations": float(absolute.mean()),
        "rmse_log1p_propagations": float(np.sqrt(np.mean(error * error))),
        "median_absolute_error": float(np.median(absolute)),
        "p90_absolute_error": float(np.quantile(absolute, 0.9)),
        "median_multiplicative_error_factor": float(np.exp(np.median(absolute))),
        "pearson": correlation(prediction, target),
        "spearman": correlation(average_ranks(prediction), average_ranks(target)),
        "mean_signed_error": float(error.mean()),
    }


def evaluate_method(
    predictions: Mapping[str, np.ndarray], sources: Sequence[ReceiptSource]
) -> dict[str, Any]:
    target = concatenate_targets(sources)
    prediction = flatten_predictions(predictions, sources)
    by_source: dict[str, Any] = {}
    by_status_values: dict[int, tuple[list[float], list[float]]] = {
        0: ([], []),
        10: ([], []),
        20: ([], []),
    }
    for source in sources:
        local_target = np.asarray([record.target for record in source.records])
        local_prediction = predictions[source.spec.source_id]
        by_source[source.spec.source_id] = metric_summary(
            local_target, local_prediction
        )
        for record, predicted in zip(source.records, local_prediction, strict=True):
            by_status_values[record.status][0].append(record.target)
            by_status_values[record.status][1].append(float(predicted))
    by_status: dict[str, Any] = {}
    for status, (targets, predicted) in by_status_values.items():
        if targets:
            by_status[str(status)] = metric_summary(
                np.asarray(targets), np.asarray(predicted)
            )
    return {
        "overall": metric_summary(target, prediction),
        "by_source": by_source,
        "by_status": by_status,
    }


def state_dict_cpu(model: nn.Module) -> dict[str, Tensor]:
    return {
        key: value.detach().cpu().contiguous().clone()
        for key, value in model.state_dict().items()
    }


def current_peak_rss_bytes() -> int:
    peak = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return peak if platform.system() == "Darwin" else peak * 1024


def resource_snapshot() -> dict[str, Any]:
    process = subprocess.run(
        ["ps", "-axo", "pid=,%cpu=,rss=,command="],
        capture_output=True,
        text=True,
        check=False,
    )
    if process.returncode:
        raise ReceiptStreamError("cannot inspect concurrent native solver load")
    native_rows: list[dict[str, Any]] = []
    for raw in process.stdout.splitlines():
        fields = raw.strip().split(maxsplit=3)
        if len(fields) != 4:
            continue
        pid_text, cpu_text, rss_text, command = fields
        if "cadical-" not in command or "core-shrinker" not in command:
            continue
        native_rows.append(
            {
                "pid": int(pid_text),
                "cpu_percent": float(cpu_text),
                "rss_bytes": int(rss_text) * 1024,
            }
        )
    memory = subprocess.run(
        ["memory_pressure"],
        capture_output=True,
        text=True,
        check=False,
    )
    free_percent: int | None = None
    if memory.returncode == 0:
        prefix = "System-wide memory free percentage:"
        for raw in memory.stdout.splitlines():
            if raw.startswith(prefix):
                free_percent = int(raw.removeprefix(prefix).strip().rstrip("%"))
                break
    if free_percent is None:
        raise ReceiptStreamError("cannot inspect system memory pressure")
    aggregate_cpu = sum(float(row["cpu_percent"]) for row in native_rows)
    report = {
        "native_exact_process_count": len(native_rows),
        "native_exact_aggregate_cpu_percent": aggregate_cpu,
        "native_exact_aggregate_rss_bytes": sum(
            int(row["rss_bytes"]) for row in native_rows
        ),
        "native_exact_processes": native_rows,
        "system_memory_free_percent": free_percent,
        "minimum_system_memory_free_percent": MIN_SYSTEM_MEMORY_FREE_PERCENT,
        "maximum_native_exact_processes": MAX_CONCURRENT_NATIVE_EXACT_PROCESSES,
        "maximum_native_exact_cpu_percent": MAX_CONCURRENT_NATIVE_EXACT_CPU_PERCENT,
    }
    report["memory_gate_passed"] = free_percent >= MIN_SYSTEM_MEMORY_FREE_PERCENT
    report["native_exact_load_gate_passed"] = (
        len(native_rows) <= MAX_CONCURRENT_NATIVE_EXACT_PROCESSES
        and aggregate_cpu <= MAX_CONCURRENT_NATIVE_EXACT_CPU_PERCENT
    )
    report["all_gates_passed"] = bool(
        report["memory_gate_passed"] and report["native_exact_load_gate_passed"]
    )
    return report


def resource_preflight() -> dict[str, Any]:
    report = resource_snapshot()
    free_percent = int(report["system_memory_free_percent"])
    if not report["memory_gate_passed"]:
        raise ReceiptStreamError(
            f"resource gate: system memory free is only {free_percent}%"
        )
    if not report["native_exact_load_gate_passed"]:
        raise ReceiptStreamError(
            "resource gate: native exact arms still own the machine; defer O1 training"
        )
    return report


def train_model(
    core_module: ModuleType,
    train_sources: Sequence[ReceiptSource],
    development_sources: Sequence[ReceiptSource],
    event_normalizer: Normalizer,
    address_normalizer: Normalizer,
    target_mean: float,
    target_scale: float,
    device: torch.device,
) -> tuple[ProofCostO1, dict[str, Any]]:
    random.seed(MODEL_SEED)
    np.random.seed(MODEL_SEED & 0xFFFFFFFF)
    torch.manual_seed(MODEL_SEED)
    model = ProofCostO1(core_module).to(device)
    optimizer = torch.optim.AdamW(
        model.parameters(), lr=LEARNING_RATE, weight_decay=WEIGHT_DECAY
    )
    best_state: dict[str, Tensor] | None = None
    best_epoch = -1
    best_development_mae = math.inf
    stale_epochs = 0
    history: list[dict[str, float | int]] = []
    for epoch in range(1, MAX_EPOCHS + 1):
        train_loss = train_epoch(
            model,
            optimizer,
            train_sources,
            event_normalizer,
            address_normalizer,
            target_mean,
            target_scale,
            device,
        )
        development_prediction = predict_o1(
            model,
            development_sources,
            event_normalizer,
            address_normalizer,
            target_mean,
            target_scale,
            device,
        )
        development_metrics = evaluate_method(
            development_prediction, development_sources
        )["overall"]
        development_mae = float(development_metrics["mae_log1p_propagations"])
        history.append(
            {
                "epoch": epoch,
                "train_smooth_l1": train_loss,
                "development_mae_log1p_propagations": development_mae,
            }
        )
        if development_mae < best_development_mae - 1e-7:
            best_development_mae = development_mae
            best_epoch = epoch
            best_state = state_dict_cpu(model)
            stale_epochs = 0
        else:
            stale_epochs += 1
        if epoch >= MIN_EPOCHS and stale_epochs >= EARLY_STOPPING_PATIENCE:
            break
    if best_state is None:
        raise ReceiptStreamError("O1 training did not produce a finite checkpoint")
    model.load_state_dict(best_state, strict=True)
    model.to(device)
    return model, {
        "best_epoch": best_epoch,
        "best_development_mae": best_development_mae,
        "epochs_completed": len(history),
        "history": history,
    }


def prediction_rows(
    sources: Sequence[ReceiptSource],
    methods: Mapping[str, Mapping[str, np.ndarray]],
) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for source in sources:
        for index, record in enumerate(source.records):
            predictions = {
                name: float(values[source.spec.source_id][index])
                for name, values in methods.items()
            }
            rows.append(
                {
                    "schema": PREDICTION_SCHEMA,
                    "split": source.spec.split,
                    "source_id": source.spec.source_id,
                    "source_snapshot_sha256": source.snapshot_sha256,
                    "query_ordinal": record.ordinal,
                    "phase": record.phase,
                    "block_size": record.block_size,
                    "query_width": record.query_mask.bit_count(),
                    "active_width_before": record.active_width_before,
                    "attempted_width": record.attempted_mask.bit_count(),
                    "proof_context": record.proof_context,
                    "reasserts_known_exact_core": record.reasserts_known_core,
                    "status_after_prediction": record.status,
                    "accepted_after_prediction": record.accepted,
                    "target_log1p_delta_propagations": record.target,
                    "target_delta_propagations": record.delta_propagations,
                    "target_log1p_wall_microseconds": record.wall_target,
                    "predictions": predictions,
                    "absolute_errors": {
                        name: abs(prediction - record.target)
                        for name, prediction in predictions.items()
                    },
                    "causal_contract": "prediction emitted at proposal token before this receipt token updated state",
                }
            )
    return rows


def proof_reuse_diagnostic(
    sources: Sequence[ReceiptSource],
    late_methods: Mapping[str, Mapping[str, np.ndarray]],
) -> dict[str, Any]:
    by_id = {source.spec.source_id: source for source in sources}
    unassisted_source = by_id["o1c0148_sealed_q0"]
    injected_source = by_id["o1c0150_injected_m244_q0"]
    if len(unassisted_source.records) != 1 or len(injected_source.records) != 1:
        raise ReceiptStreamError(
            "paired M244 proof-reuse diagnostic is not one query each"
        )
    unassisted = unassisted_source.records[0]
    injected = injected_source.records[0]
    if (
        unassisted.query_mask != injected.query_mask
        or unassisted.initial_mask != injected.initial_mask
        or unassisted_source.header.get("candidate_hex")
        != injected_source.header.get("candidate_hex")
    ):
        raise ReceiptStreamError("paired M244 proof-reuse identities differ")
    predictions: dict[str, Any] = {}
    for name, values in late_methods.items():
        predicted_unassisted = float(values[unassisted_source.spec.source_id][0])
        predicted_injected = float(values[injected_source.spec.source_id][0])
        predictions[name] = {
            "unassisted": predicted_unassisted,
            "injected": predicted_injected,
            "injected_minus_unassisted": predicted_injected - predicted_unassisted,
            "correctly_orders_injected_as_cheaper": predicted_injected
            < predicted_unassisted,
        }
    return {
        "pair_contract": {
            "same_candidate": True,
            "same_initial_mask": True,
            "same_query_mask": True,
            "only_encoded_operator_difference": "proven M244 clause available to the solver",
        },
        "unassisted": {
            "source_id": unassisted.source_id,
            "status": unassisted.status,
            "delta_conflicts": unassisted.delta_conflicts,
            "delta_decisions": unassisted.delta_decisions,
            "delta_propagations": unassisted.delta_propagations,
            "wall_microseconds": unassisted.wall_microseconds,
        },
        "injected": {
            "source_id": injected.source_id,
            "status": injected.status,
            "delta_conflicts": injected.delta_conflicts,
            "delta_decisions": injected.delta_decisions,
            "delta_propagations": injected.delta_propagations,
            "wall_microseconds": injected.wall_microseconds,
        },
        "measured_reactivation_factor": {
            "propagations_unassisted_over_injected": unassisted.delta_propagations
            / injected.delta_propagations,
            "query_wall_unassisted_over_injected": unassisted.wall_microseconds
            / injected.wall_microseconds,
        },
        "model_predictions": predictions,
        "inferential_status": "single exact paired proof-reuse control; mechanism label for routing, not enough independent pairs to estimate population generalization",
    }


def serialize_checkpoint(
    model: ProofCostO1,
    core_sha256: str,
    manifest_sha256: str,
    event_normalizer: Normalizer,
    address_normalizer: Normalizer,
    target_mean: float,
    target_scale: float,
    training: Mapping[str, Any],
) -> bytes:
    buffer = io.BytesIO()
    torch.save(
        {
            "schema": CHECKPOINT_SCHEMA,
            "model_seed": MODEL_SEED,
            "core_source_sha256": core_sha256,
            "corpus_manifest_sha256": manifest_sha256,
            "model_config": model.config.describe(),
            "event_feature_names": EVENT_FEATURE_NAMES,
            "address_feature_names": ADDRESS_FEATURE_NAMES,
            "event_normalizer": event_normalizer.describe(),
            "address_normalizer": address_normalizer.describe(),
            "target_mean": target_mean,
            "target_scale": target_scale,
            "training": dict(training),
            "state_dict": state_dict_cpu(model),
        },
        buffer,
    )
    return buffer.getvalue()


def run_experiment(device_name: str) -> dict[str, Any]:
    if RESULT_PATH.exists() or PREDICTIONS_PATH.exists() or CHECKPOINT_PATH.exists():
        raise ReceiptStreamError(
            "O1C0153 outputs already exist; immutable run will not overwrite"
        )
    launch_resources = resource_preflight()
    manifest = load_corpus_manifest()
    sources = load_sources(manifest)
    proof_reuse_evidence = validate_proof_reuse_evidence(sources)
    train_sources = split_sources(sources, "train")
    development_sources = split_sources(sources, "development")
    test_sources = split_sources(sources, "test")
    late_sources = split_sources(sources, "late_diagnostic")
    train_events = np.concatenate([source.events for source in train_sources])
    train_addresses = np.concatenate([source.addresses for source in train_sources])
    event_normalizer = fit_normalizer(train_events)
    address_normalizer = fit_normalizer(train_addresses)
    train_target = concatenate_targets(train_sources)
    target_mean = float(train_target.mean())
    target_scale = float(train_target.std())
    if not math.isfinite(target_scale) or target_scale < 1e-6:
        raise ReceiptStreamError("training target has no usable variance")

    if device_name == "mps" and not torch.backends.mps.is_available():
        raise ReceiptStreamError("MPS was requested but is unavailable")
    device = torch.device(device_name)
    core_sha256 = sha256_path(CORE_SOURCE)
    core_module = load_module(CORE_SOURCE)
    started = time.perf_counter()
    model, training = train_model(
        core_module,
        train_sources,
        development_sources,
        event_normalizer,
        address_normalizer,
        target_mean,
        target_scale,
        device,
    )

    ridge = fit_ridge(train_sources, development_sources)
    ewma = fit_ewma(train_sources, development_sources)
    constant_value = target_mean
    all_splits = {
        "train": train_sources,
        "development": development_sources,
        "test": test_sources,
        "late_diagnostic": late_sources,
    }
    all_methods_by_split: dict[str, dict[str, dict[str, np.ndarray]]] = {}
    evaluations: dict[str, Any] = {}
    for split, split_rows in all_splits.items():
        methods = {
            "o1": predict_o1(
                model,
                split_rows,
                event_normalizer,
                address_normalizer,
                target_mean,
                target_scale,
                device,
            ),
            "ridge_static": predict_ridge(ridge, split_rows),
            "ewma_causal": predict_ewma(ewma, split_rows),
            "constant_train_mean": predict_constant(constant_value, split_rows),
        }
        all_methods_by_split[split] = methods
        evaluations[split] = {
            name: evaluate_method(predictions, split_rows)
            for name, predictions in methods.items()
        }
    reuse_diagnostic = proof_reuse_diagnostic(
        sources, all_methods_by_split["late_diagnostic"]
    )

    rows: list[dict[str, Any]] = []
    for split, split_rows in all_splits.items():
        rows.extend(prediction_rows(split_rows, all_methods_by_split[split]))
    prediction_payload = b"".join(canonical_bytes(row) + b"\n" for row in rows)
    prediction_sha256 = sha256_bytes(prediction_payload)

    manifest_sha256 = sha256_path(CORPUS_MANIFEST)
    checkpoint_payload = serialize_checkpoint(
        model,
        core_sha256,
        manifest_sha256,
        event_normalizer,
        address_normalizer,
        target_mean,
        target_scale,
        training,
    )
    checkpoint_sha256 = sha256_bytes(checkpoint_payload)
    checkpoint_parameters = sum(parameter.numel() for parameter in model.parameters())
    peak_rss = current_peak_rss_bytes()
    if peak_rss > RSS_BUDGET_BYTES:
        raise ReceiptStreamError(
            f"peak RSS exceeded encoded 1GB budget: {peak_rss} bytes"
        )
    if (
        atomic_create(PREDICTIONS_PATH, prediction_payload, read_only=True)
        != prediction_sha256
    ):
        raise AssertionError("published prediction hash differs")
    if atomic_create(CHECKPOINT_PATH, checkpoint_payload) != checkpoint_sha256:
        raise AssertionError("published checkpoint hash differs")

    test_o1 = evaluations["test"]["o1"]["overall"]
    test_ridge = evaluations["test"]["ridge_static"]["overall"]
    test_ewma = evaluations["test"]["ewma_causal"]["overall"]
    o1_beats_both = test_o1["mae_log1p_propagations"] < min(
        test_ridge["mae_log1p_propagations"],
        test_ewma["mae_log1p_propagations"],
    )
    source_rows = manifest["sources"]
    result: dict[str, Any] = {
        "schema": RESULT_SCHEMA,
        "attempt_id": "O1C-0153",
        "recorded_at": now(),
        "status": "COMPLETE",
        "target_selection": {
            "primary": "log1p(delta_propagations)",
            "actionable_use": "rank or defer proposed exact-solver operators by predicted proof work before spending the call",
            "honest_label_rows": sum(len(source.records) for source in sources),
            "accepted_exact_deletion_rows": sum(
                record.accepted for source in sources for record in source.records
            ),
            "why_not_status20_or_gain": "accepted exact-deletion labels are too sparse for a primary neural target",
            "proof_reuse_operator_context_is_explicit": True,
            "proof_context_rows": {
                context: sum(
                    record.proof_context == context
                    for source in sources
                    for record in source.records
                )
                for context in (
                    "unassisted",
                    "persistent_exact_core_available",
                    "injected_exact_core",
                )
            },
        },
        "causal_contract": {
            "token_order_per_query": [
                "proposal_read_no_state_update",
                "receipt_state_update",
            ],
            "current_result_visible_to_current_prediction": False,
            "prior_receipts_visible_through_fixed_state": True,
            "query_tokens_byte_preserve_carried_state": True,
            "target_key_or_reveal_used": False,
            "key_model_hex_used": False,
            "solver_or_cnf_invoked": False,
            "model_parameter_updates_during_evaluation": False,
        },
        "split": {
            "policy": manifest["split_contract"],
            "sources": source_rows,
            "query_rows": {
                split: sum(len(source.records) for source in split_rows)
                for split, split_rows in all_splits.items()
            },
        },
        "model": {
            "mechanism": "local O1 selective log-complement GSSM plus key-conditioned multi-slot holographic binding",
            "core_source": str(CORE_SOURCE.relative_to(ROOT)),
            "core_source_sha256": core_sha256,
            "core_upstream_o1_commit": model.config.describe()["source_o1_commit"],
            "config": model.config.describe(),
            "trainable_parameters": checkpoint_parameters,
            "fast_state_bytes_batch1": model.config.fast_state_bytes(),
            "state_bytes_independent_of_stream_length": True,
            "event_features": list(EVENT_FEATURE_NAMES),
            "address_features": list(ADDRESS_FEATURE_NAMES),
            "event_normalizer": event_normalizer.describe(),
            "address_normalizer": address_normalizer.describe(),
            "target_train_mean": target_mean,
            "target_train_scale": target_scale,
            "training": training,
            "checkpoint": str(CHECKPOINT_PATH.relative_to(ROOT)),
            "checkpoint_sha256": checkpoint_sha256,
        },
        "baselines": {
            "ridge_static": {
                "description": "closed-form ridge on the current proposal only; no receipt state",
                "alpha_selected_on_development": ridge["alpha"],
                "development_mae": ridge["development_mae"],
            },
            "ewma_causal": {
                "description": "one-scalar causal EWMA of completed proof costs",
                "alpha_selected_on_development": ewma["alpha"],
                "initial_train_mean": ewma["initial"],
                "development_mae": ewma["development_mae"],
                "state_bytes_float64": 8,
            },
            "constant_train_mean": constant_value,
        },
        "evaluation": evaluations,
        "exact_paired_proof_reuse_diagnostic": reuse_diagnostic,
        "primary_comparison": {
            "split": "test",
            "test_source_count": len(test_sources),
            "test_rows": sum(len(source.records) for source in test_sources),
            "o1_mae": test_o1["mae_log1p_propagations"],
            "ridge_mae": test_ridge["mae_log1p_propagations"],
            "ewma_mae": test_ewma["mae_log1p_propagations"],
            "o1_minus_ridge_mae": test_o1["mae_log1p_propagations"]
            - test_ridge["mae_log1p_propagations"],
            "o1_minus_ewma_mae": test_o1["mae_log1p_propagations"]
            - test_ewma["mae_log1p_propagations"],
            "o1_outperformed_both_predeclared_baselines": o1_beats_both,
        },
        "artifacts": {
            "experiment_source": str(Path(__file__).resolve().relative_to(ROOT)),
            "experiment_source_sha256": sha256_path(Path(__file__)),
            "corpus_manifest": str(CORPUS_MANIFEST.relative_to(ROOT)),
            "corpus_manifest_sha256": manifest_sha256,
            "predictions": str(PREDICTIONS_PATH.relative_to(ROOT)),
            "predictions_sha256": prediction_sha256,
            "checkpoint": str(CHECKPOINT_PATH.relative_to(ROOT)),
            "checkpoint_sha256": checkpoint_sha256,
            "proof_reuse_context_evidence": proof_reuse_evidence,
        },
        "claim_boundary": {
            "proof_cost_reader_trained": True,
            "source_disjoint_chronological_test_completed": True,
            "test_was_blinded": False,
            "late_diagnostic_rows_are_inferentially_sufficient": False,
            "proof_reuse_population_effect_learned": False,
            "operator_order_deployed": False,
            "solver_speedup_claim": False,
            "new_exact_core_claim": False,
            "key_recovery_claim": False,
            "interpretation": (
                "The bounded O1 state beat both baselines on the locked source-disjoint test."
                if o1_beats_both
                else "The bounded O1 state did not beat both baselines on the locked source-disjoint test; preserve this as a routing breadcrumb, not a speedup claim."
            ),
        },
        "runtime": {
            "device": str(device),
            "torch_threads": torch.get_num_threads(),
            "elapsed_seconds": time.perf_counter() - started,
            "peak_rss_bytes": peak_rss,
            "rss_budget_bytes": RSS_BUDGET_BYTES,
            "launch_resource_preflight": launch_resources,
            "python": platform.python_version(),
            "torch": torch.__version__,
        },
    }
    result["scientific_payload_sha256"] = sha256_bytes(
        canonical_bytes(
            {
                key: value
                for key, value in result.items()
                if key not in {"recorded_at", "runtime", "scientific_payload_sha256"}
            }
        )
    )
    result_payload = (
        json.dumps(result, indent=2, sort_keys=True, allow_nan=False).encode("ascii")
        + b"\n"
    )
    result_sha256 = atomic_create(RESULT_PATH, result_payload, read_only=True)
    return {
        "status": result["status"],
        "result": str(RESULT_PATH),
        "result_sha256": result_sha256,
        "predictions_sha256": prediction_sha256,
        "checkpoint_sha256": checkpoint_sha256,
        "primary_comparison": result["primary_comparison"],
        "runtime": result["runtime"],
    }


def self_test() -> dict[str, Any]:
    torch.set_num_threads(1)
    core_module = load_module(CORE_SOURCE)
    model = ProofCostO1(core_module).cpu().eval()
    attempted = (1 << 8) - 1
    active = (1 << KEY_BITS) - 1
    query = active & ~attempted
    record = QueryRecord(
        source_id="self_test",
        split="smoke",
        ordinal=0,
        phase="chunk_deletion",
        block_size=8,
        initial_width=KEY_BITS,
        active_width_before=KEY_BITS,
        conflict_limit=4096,
        attempted_mask=attempted,
        query_mask=query,
        result_mask=query,
        status=20,
        accepted=True,
        result_width=248,
        active_width_after=248,
        delta_conflicts=1200,
        delta_decisions=2500,
        delta_propagations=90_000_000,
        wall_microseconds=30_000_000,
        initial_mask=active,
        proof_context="injected_exact_core",
        reasserts_known_core=True,
    )
    proposal = torch.from_numpy(event_features(record, receipt=False))[None, None]
    receipt = torch.from_numpy(event_features(record, receipt=True))[None, None]
    address = torch.from_numpy(address_features(record))[None, None]
    state = model.core.initial_state(1)
    before = state.to_bytes(model.config)
    with torch.inference_mode():
        _prediction, queried = model(
            proposal,
            address,
            torch.zeros((1, 1), dtype=torch.bool),
            state,
        )
        _ignored, updated = model(
            receipt,
            address,
            torch.ones((1, 1), dtype=torch.bool),
            queried,
        )
    if queried is not state or queried.to_bytes(model.config) != before:
        raise ReceiptStreamError("proposal token mutated carried state")
    if updated.to_bytes(model.config) == before:
        raise ReceiptStreamError("receipt token failed to update carried state")
    optimizer = torch.optim.AdamW(model.parameters(), lr=1e-3)
    paired_events = torch.cat((proposal, receipt), dim=1)
    paired_addresses = torch.cat((address, address), dim=1)
    paired_updates = torch.tensor([[False, True]])
    for _step in range(2):
        optimizer.zero_grad(set_to_none=True)
        output, _state = model(
            paired_events,
            paired_addresses,
            paired_updates,
            None,
        )
        loss = F.smooth_l1_loss(output[:, 0], torch.tensor([0.5]))
        loss.backward()
        gradients = [
            parameter.grad
            for parameter in model.parameters()
            if parameter.grad is not None
        ]
        if not gradients or not all(
            bool(torch.isfinite(value).all()) for value in gradients
        ):
            raise ReceiptStreamError("tiny training step produced invalid gradients")
        optimizer.step()
    if not any(
        parameter.grad is not None and bool((parameter.grad != 0).any())
        for parameter in model.core.parameters()
    ):
        raise ReceiptStreamError("tiny training step did not reach O1 core parameters")
    if len(EVENT_FEATURE_NAMES) != 97 or len(ADDRESS_FEATURE_NAMES) != 43:
        raise ReceiptStreamError("encoded feature dimensions changed")
    return {
        "status": "PASS",
        "event_dimension": len(EVENT_FEATURE_NAMES),
        "address_dimension": len(ADDRESS_FEATURE_NAMES),
        "fast_state_bytes": model.config.fast_state_bytes(),
        "trainable_parameters": sum(
            parameter.numel() for parameter in model.parameters()
        ),
        "query_state_byte_preserving": True,
        "receipt_updates_state": True,
        "two_step_backward": True,
    }


def inspect_corpus() -> dict[str, Any]:
    manifest = load_corpus_manifest()
    sources = load_sources(manifest)
    split_counts: dict[str, int] = {}
    status_counts: dict[str, dict[str, int]] = {}
    accepted_counts: dict[str, int] = {}
    for source in sources:
        split = source.spec.split
        split_counts[split] = split_counts.get(split, 0) + len(source.records)
        status = status_counts.setdefault(split, {"0": 0, "10": 0, "20": 0})
        for record in source.records:
            status[str(record.status)] += 1
            accepted_counts[split] = accepted_counts.get(split, 0) + int(
                record.accepted
            )
    return {
        "status": "PASS",
        "manifest_sha256": sha256_path(CORPUS_MANIFEST),
        "source_count": len(sources),
        "query_rows": split_counts,
        "status_counts": status_counts,
        "accepted_exact_deletions": accepted_counts,
    }


def create_preflight() -> dict[str, Any]:
    if PREFLIGHT_PATH.exists():
        existing = strict_object(PREFLIGHT_PATH.read_bytes(), str(PREFLIGHT_PATH))
        if (
            existing.get("schema") != PREFLIGHT_SCHEMA
            or existing.get("attempt_id") != "O1C-0153"
        ):
            raise ReceiptStreamError("existing O1C0153 preflight contract differs")
        return {
            "status": existing.get("status"),
            "preflight": str(PREFLIGHT_PATH),
            "preflight_sha256": sha256_path(PREFLIGHT_PATH),
            "experiment_source_sha256": existing.get("artifacts", {}).get(
                "experiment_source_sha256"
            ),
            "resource_gate_passed": existing.get("resource_observation", {}).get(
                "all_gates_passed"
            ),
        }

    manifest = load_corpus_manifest()
    sources = load_sources(manifest)
    smoke = self_test()
    corpus = inspect_corpus()
    train_sources = split_sources(sources, "train")
    development_sources = split_sources(sources, "development")
    ridge = fit_ridge(train_sources, development_sources)
    ewma = fit_ewma(train_sources, development_sources)
    resources = resource_snapshot()
    by_id = {source.spec.source_id: source for source in sources}
    unassisted = by_id["o1c0148_sealed_q0"].records[0]
    injected = by_id["o1c0150_injected_m244_q0"].records[0]
    if (
        unassisted.query_mask != injected.query_mask
        or unassisted.initial_mask != injected.initial_mask
    ):
        raise ReceiptStreamError("preflight proof-reuse pair identity differs")

    source_path = Path(__file__).resolve()
    run_ready = bool(resources["all_gates_passed"])
    payload: dict[str, Any] = {
        "schema": PREFLIGHT_SCHEMA,
        "attempt_id": "O1C-0153",
        "recorded_at": now(),
        "status": (
            "GO"
            if run_ready
            else "GO_IMPLEMENTATION_READY_SCIENTIFIC_RUN_DEFERRED_RESOURCE_GATE"
        ),
        "classification": "CONTINUAL_PROOF_GUIDED_SEARCH_PREFLIGHT",
        "mechanism": {
            "name": "continual proof-guided search",
            "informal_name": "intelligent brute-force learning",
            "controller_loop": [
                "proposal",
                "predicted_exact_query_cost",
                "exact_query",
                "public_proof_receipt",
                "bounded_O1_state_update",
            ],
            "primary_target": "log1p(delta_propagations)",
            "actionable_use": "rank or defer exact-solver operators before paying their proof cost",
            "future_reward_extension": "combine predicted cost with exact coverage/gain when the receipt corpus contains enough positive gains",
        },
        "causal_contract": {
            "proposal_reads_state_without_update": True,
            "current_receipt_hidden_from_current_prediction": True,
            "receipt_updates_state_for_future_predictions": True,
            "fixed_state_bytes_batch1": smoke["fast_state_bytes"],
            "state_bytes_independent_of_stream_length": True,
            "event_dimension": smoke["event_dimension"],
            "address_dimension": smoke["address_dimension"],
            "trainable_parameters": smoke["trainable_parameters"],
        },
        "corpus": {
            "manifest_sha256": sha256_path(CORPUS_MANIFEST),
            "source_count": corpus["source_count"],
            "query_rows": corpus["query_rows"],
            "status_counts": corpus["status_counts"],
            "accepted_exact_deletions": corpus["accepted_exact_deletions"],
            "split_contract": manifest["split_contract"],
            "snapshots": [
                {
                    "source_id": row["source_id"],
                    "split": row["split"],
                    "path": row["snapshot_path"],
                    "sha256": row["snapshot_sha256"],
                    "bytes": row["complete_prefix_bytes"],
                    "query_rows": row["query_rows"],
                }
                for row in manifest["sources"]
            ],
        },
        "baseline_preflight": {
            "selection_population": "development only",
            "test_metrics_computed": False,
            "ridge_static": {
                "alpha": ridge["alpha"],
                "development_mae_log1p_propagations": ridge["development_mae"],
            },
            "ewma_causal": {
                "alpha": ewma["alpha"],
                "development_mae_log1p_propagations": ewma["development_mae"],
            },
        },
        "proof_reuse_anchor": {
            "pair": ["O1C-0148", "O1C-0150"],
            "same_candidate_initial_mask_and_query_mask": True,
            "unassisted_delta_propagations": unassisted.delta_propagations,
            "injected_delta_propagations": injected.delta_propagations,
            "unassisted_wall_microseconds": unassisted.wall_microseconds,
            "injected_wall_microseconds": injected.wall_microseconds,
            "measured_propagation_reactivation_factor": (
                unassisted.delta_propagations / injected.delta_propagations
            ),
            "measured_query_wall_reactivation_factor": (
                unassisted.wall_microseconds / injected.wall_microseconds
            ),
            "inferential_boundary": "one exact paired operator receipt; retained as a routing anchor, not a population estimate",
        },
        "resource_observation": resources,
        "launch_contract": {
            "command": "python3 scratch/o1c0153_proof_receipt_stream/proof_receipt_stream.py run --device mps",
            "torch_and_blas_threads": 1,
            "peak_rss_budget_bytes": RSS_BUDGET_BYTES,
            "solver_or_cnf_invoked_by_run": False,
            "scientific_run_started_by_preflight": False,
            "run_must_wait_for_resource_gate": not run_ready,
        },
        "checks": {
            "causal_state_self_test": smoke,
            "frozen_corpus_validation": corpus,
            "sealed_proof_reuse_evidence": validate_proof_reuse_evidence(sources),
            "baseline_fit_on_train_and_development": True,
        },
        "artifacts": {
            "experiment_source": str(source_path.relative_to(ROOT)),
            "experiment_source_sha256": sha256_path(source_path),
            "readme": str((HERE / "README.md").relative_to(ROOT)),
            "readme_sha256": sha256_path(HERE / "README.md"),
            "o1_core_source": str(CORE_SOURCE.relative_to(ROOT)),
            "o1_core_source_sha256": sha256_path(CORE_SOURCE),
            "corpus_manifest": str(CORPUS_MANIFEST.relative_to(ROOT)),
            "corpus_manifest_sha256": sha256_path(CORPUS_MANIFEST),
        },
        "claim_boundary": {
            "scientific_training_completed": False,
            "test_evaluation_completed": False,
            "operator_order_deployed": False,
            "solver_speedup_claimed": False,
            "new_exact_core_claimed": False,
            "key_recovery_claimed": False,
            "target_or_reveal_consumed": False,
            "scientific_solver_calls": 0,
        },
    }
    payload["scientific_payload_sha256"] = sha256_bytes(
        canonical_bytes(
            {
                key: value
                for key, value in payload.items()
                if key not in {"recorded_at", "resource_observation"}
            }
        )
    )
    encoded = (
        json.dumps(payload, indent=2, sort_keys=True, allow_nan=False).encode("ascii")
        + b"\n"
    )
    preflight_sha256 = atomic_create(PREFLIGHT_PATH, encoded, read_only=True)
    return {
        "status": payload["status"],
        "preflight": str(PREFLIGHT_PATH),
        "preflight_sha256": preflight_sha256,
        "experiment_source_sha256": payload["artifacts"]["experiment_source_sha256"],
        "resource_gate_passed": run_ready,
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser(
        "freeze", help="atomically snapshot complete receipt prefixes"
    )
    subparsers.add_parser("inspect", help="validate and summarize the frozen corpus")
    subparsers.add_parser("self-test", help="run a tiny CPU causal-state smoke test")
    subparsers.add_parser(
        "preflight", help="seal the implementation/corpus preflight without training"
    )
    run = subparsers.add_parser(
        "run", help="train and evaluate the immutable experiment"
    )
    run.add_argument("--device", choices=("cpu", "mps"), default="cpu")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
    os.environ.setdefault("MKL_NUM_THREADS", "1")
    os.environ.setdefault("VECLIB_MAXIMUM_THREADS", "1")
    torch.set_num_threads(1)
    torch.set_num_interop_threads(1)
    if args.command == "freeze":
        manifest = freeze_corpus()
        output = {
            "status": "FROZEN",
            "manifest": str(CORPUS_MANIFEST),
            "manifest_sha256": sha256_path(CORPUS_MANIFEST),
            "source_count": len(manifest["sources"]),
        }
    elif args.command == "inspect":
        output = inspect_corpus()
    elif args.command == "self-test":
        output = self_test()
    elif args.command == "preflight":
        output = create_preflight()
    elif args.command == "run":
        output = run_experiment(args.device)
    else:  # pragma: no cover
        raise AssertionError("unreachable command")
    sys.stdout.buffer.write(canonical_bytes(output) + b"\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ReceiptStreamError as error:
        print(f"proof-receipt-stream: {error}", file=sys.stderr)
        raise SystemExit(2) from None
