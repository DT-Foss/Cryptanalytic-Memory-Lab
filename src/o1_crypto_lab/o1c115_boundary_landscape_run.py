"""Reproduce O1C-0115's consumed-target boundary-direction diagnostic."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import resource
import stat
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence, cast

import numpy as np

from .causal_attic_v1 import canonical_json_bytes
from .full256_broker import public_view_from_publication, verify_reveal
from .living_inverse import PublicTargetView
from .o1c113_lineage_maximin_rank import (
    BLOCK_ROTATED_CONTROL,
    DECOY_COUNT,
    LINEAGE_COUNT,
    PRIMARY_CONTROL,
    Registry,
    build_forward_runtime,
    evaluate_candidate_assignments,
    load_page23_registry,
    required_forward_variables,
    score_assignments,
)


ATTEMPT_ID = "O1C-0115"
CONFIG_SCHEMA = "o1-256-o1c115-boundary-landscape-config-v1"
RESULT_SCHEMA = "o1-256-o1c115-boundary-landscape-result-v1"
RESOURCE_SCHEMA = "o1-256-o1c115-boundary-landscape-resource-v1"
DEFAULT_CONFIG_RELATIVE = Path("configs/o1c115_boundary_landscape_v1.json")
DEFAULT_RESULT_RELATIVE = Path(
    "research/O1C0115_BOUNDARY_LANDSCAPE_RESULT_20260721.json"
)
CAPSULE_SLUG = "O1C-0115_boundary-landscape-v1"
DOMAIN = b"o1c115-boundary-landscape-v1"
RADII = (8, 16, 32, 64, 128)
MASKS_PER_RADIUS = 8
BITS = 256
CONTROLS = (PRIMARY_CONTROL, BLOCK_ROTATED_CONTROL)
MASK_MANIFEST_SHA256 = (
    "884cbdff0064e63d983793d238863431ffd58cc64fddfb642e0fcc705c987431"
)
NULL_CLASSIFICATION = "RETROSPECTIVE_BOUNDARY_NO_LOCAL_DIRECTION"
RESOURCE_CLASSIFICATION = "O1C115_RESOURCE_CEILING_EXCEEDED"


class O1C115RunError(RuntimeError):
    """A source seal, mask, score, lifecycle fact, or metric differs."""


@dataclass(frozen=True)
class BasePanel:
    """One deterministic wrong-key base followed by all 256 neighbors."""

    radius: int
    mask_index: int
    wrong_bits: tuple[int, ...]
    start: int


def lab_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise O1C115RunError(f"{label} differs")
    return cast(Mapping[str, object], value)


def _digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise O1C115RunError(f"{label} differs")
    return value


def _positive_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise O1C115RunError(f"{label} differs")
    return value


def _nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise O1C115RunError(f"{label} differs")
    return value


def _number(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise O1C115RunError(f"{label} differs")
    converted = float(value)
    if not np.isfinite(converted):
        raise O1C115RunError(f"{label} differs")
    return converted


def _relative_path(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value or Path(value).is_absolute():
        raise O1C115RunError(f"{label} differs")
    path = root / value
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError) as error:
        raise O1C115RunError(f"{label} escapes lab root") from error
    return path


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as error:
        raise O1C115RunError(f"{label} is unreadable") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise O1C115RunError(f"{label} is not a regular file")
    return payload


def _read_sealed(
    root: Path, row_value: object, label: str
) -> tuple[Path, bytes]:
    row = _mapping(row_value, label)
    if set(row) != {"path", "serialized_bytes", "sha256"}:
        raise O1C115RunError(f"{label} row differs")
    path = _relative_path(root, row.get("path"), label)
    payload = _read_regular(path, label)
    if (
        len(payload) != _positive_integer(row.get("serialized_bytes"), label)
        or _sha256(payload) != _digest(row.get("sha256"), label)
    ):
        raise O1C115RunError(f"{label} seal differs")
    return path, payload


def _json(payload: bytes, label: str) -> Mapping[str, object]:
    try:
        value = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise O1C115RunError(f"{label} JSON differs") from error
    return _mapping(value, label)


def _atomic_new(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    if path.exists() or temporary.exists():
        raise O1C115RunError(f"refusing to overwrite {path}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)
        temporary.unlink()
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def _manifest(capsule: Path) -> bytes:
    lines: list[str] = []
    for path in sorted(item for item in capsule.rglob("*") if item.is_file()):
        if path.name == "artifacts.sha256":
            continue
        payload = _read_regular(path, f"capsule artifact {path.name}")
        lines.append(f"{_sha256(payload)}  {path.relative_to(capsule)}\n")
    return "".join(lines).encode("ascii")


def make_mask(radius: int, mask_index: int) -> tuple[int, ...]:
    """Return one exact SHA-ranked injected-error mask."""

    if radius not in RADII or not 0 <= mask_index < MASKS_PER_RADIUS:
        raise O1C115RunError("mask coordinate differs")

    def digest(bit: int) -> bytes:
        return hashlib.sha256(
            DOMAIN
            + radius.to_bytes(2, "little")
            + mask_index.to_bytes(2, "little")
            + bit.to_bytes(2, "little")
        ).digest()

    ranked = sorted(range(BITS), key=lambda bit: (digest(bit), bit))
    return tuple(sorted(ranked[:radius]))


def mask_manifest() -> tuple[list[dict[str, object]], bytes]:
    rows: list[dict[str, object]] = []
    for radius in RADII:
        for mask_index in range(MASKS_PER_RADIUS):
            packed = bytearray(32)
            for bit in make_mask(radius, mask_index):
                packed[bit // 8] |= 1 << (bit % 8)
            rows.append(
                {
                    "radius": radius,
                    "mask_index": mask_index,
                    "bitset_sha256": _sha256(bytes(packed)),
                }
            )
    payload = json.dumps(
        rows, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    if _sha256(payload) != MASK_MANIFEST_SHA256:
        raise O1C115RunError("mask manifest differs")
    return rows, payload


def _flip_bits(key: bytes, bits: Sequence[int]) -> bytes:
    if len(key) != 32:
        raise O1C115RunError("key length differs")
    changed = bytearray(key)
    for bit in bits:
        if isinstance(bit, bool) or not isinstance(bit, int) or not 0 <= bit < BITS:
            raise O1C115RunError("key-bit index differs")
        changed[bit // 8] ^= 1 << (bit % 8)
    return bytes(changed)


def candidate_panel(truth_key: bytes) -> tuple[tuple[bytes, ...], tuple[BasePanel, ...]]:
    """Generate each base followed by bit-ordered one-flip neighbors."""

    keys: list[bytes] = []
    panels: list[BasePanel] = []
    for radius in RADII:
        for mask_index in range(MASKS_PER_RADIUS):
            wrong_bits = make_mask(radius, mask_index)
            base = _flip_bits(truth_key, wrong_bits)
            start = len(keys)
            keys.append(base)
            keys.extend(_flip_bits(base, (bit,)) for bit in range(BITS))
            panels.append(
                BasePanel(
                    radius=radius,
                    mask_index=mask_index,
                    wrong_bits=wrong_bits,
                    start=start,
                )
            )
    if len(keys) != len(RADII) * MASKS_PER_RADIUS * (BITS + 1):
        raise O1C115RunError("candidate count differs")
    if len(set(keys)) != len(keys):
        raise O1C115RunError("candidate panel contains duplicates")
    return tuple(keys), tuple(panels)


def inverse_prefix_scalar(
    candidate_scores: np.ndarray, decoy_scores: np.ndarray
) -> np.ndarray:
    """Insert each candidate separately with ascending lineage midranks."""

    candidates = np.asarray(candidate_scores, dtype=np.float64)
    decoys = np.asarray(decoy_scores, dtype=np.float64)
    if (
        candidates.ndim != 2
        or candidates.shape[0] != LINEAGE_COUNT
        or decoys.shape != (LINEAGE_COUNT, DECOY_COUNT)
        or not np.all(np.isfinite(candidates))
        or not np.all(np.isfinite(decoys))
    ):
        raise O1C115RunError("inverse scalar input differs")
    population = DECOY_COUNT + 1
    cumulative_log = np.zeros(candidates.shape[1], dtype=np.float64)
    for lineage in range(LINEAGE_COUNT):
        ordered = np.sort(decoys[lineage])
        values = candidates[lineage]
        lower = np.searchsorted(ordered, values, side="left")
        upper = np.searchsorted(ordered, values, side="right")
        ranks = lower.astype(np.float64) + (upper - lower + 2.0) / 2.0
        quantiles = (ranks - 0.5) / population
        cumulative_log += np.log(quantiles)
    scalar = np.exp(cumulative_log / LINEAGE_COUNT)
    if not np.all(np.isfinite(scalar)) or np.any(scalar <= 0.0):
        raise O1C115RunError("inverse scalar output differs")
    return scalar


def _midranks(values: np.ndarray) -> np.ndarray:
    array = np.asarray(values, dtype=np.float64)
    if array.ndim != 1 or array.size < 1 or not np.all(np.isfinite(array)):
        raise O1C115RunError("midrank input differs")
    order = np.argsort(array, kind="stable")
    ordered = array[order]
    boundaries = np.flatnonzero(
        np.r_[True, ordered[1:] != ordered[:-1], True]
    )
    ranks = np.empty(array.size, dtype=np.float64)
    for start, stop in zip(boundaries[:-1], boundaries[1:], strict=True):
        ranks[order[start:stop]] = (start + 1 + stop) / 2.0
    return ranks


def auc_direction(delta: np.ndarray, wrong: np.ndarray) -> float:
    """Return P(delta_wrong > delta_correct), with half credit for ties."""

    values = np.asarray(delta, dtype=np.float64)
    labels = np.asarray(wrong, dtype=np.bool_)
    if (
        values.shape != (BITS,)
        or labels.shape != (BITS,)
        or not np.all(np.isfinite(values))
    ):
        raise O1C115RunError("AUC input differs")
    positive = int(np.sum(labels))
    negative = BITS - positive
    if positive == 0 or negative == 0:
        raise O1C115RunError("AUC classes differ")
    ranks = _midranks(values)
    return float(
        (np.sum(ranks[labels]) - positive * (positive + 1) / 2.0)
        / (positive * negative)
    )


def _pooled_auc(deltas: Sequence[np.ndarray], labels: Sequence[np.ndarray]) -> float:
    values = np.concatenate(deltas)
    wrong = np.concatenate(labels)
    positive = int(np.sum(wrong))
    negative = int(wrong.size - positive)
    ranks = _midranks(values)
    return float(
        (np.sum(ranks[wrong]) - positive * (positive + 1) / 2.0)
        / (positive * negative)
    )


def _pearson(left: np.ndarray, right: np.ndarray) -> float:
    x = np.asarray(left, dtype=np.float64)
    y = np.asarray(right, dtype=np.float64)
    if x.shape != y.shape or x.ndim != 1 or x.size < 2:
        raise O1C115RunError("correlation input differs")
    x = x - np.mean(x)
    y = y - np.mean(y)
    denominator = float(np.sqrt(np.dot(x, x) * np.dot(y, y)))
    if denominator == 0.0:
        raise O1C115RunError("correlation is degenerate")
    return float(np.dot(x, y) / denominator)


def _bootstrap_radius(
    details: Sequence[dict[str, object]], *, radius: int, arm_index: int
) -> dict[str, object]:
    selected = [row for row in details if row["radius"] == radius]
    if len(selected) != MASKS_PER_RADIUS:
        raise O1C115RunError("radius detail count differs")
    deltas = [cast(np.ndarray, row["delta"]) for row in selected]
    labels = [cast(np.ndarray, row["wrong_mask"]) for row in selected]
    auc = _pooled_auc(deltas, labels)
    wrong_total = radius * MASKS_PER_RADIUS
    correct_total = (BITS - radius) * MASKS_PER_RADIUS
    wrong_improve = sum(
        _nonnegative_integer(row.get("wrong_improve_count"), "wrong improve")
        for row in selected
    )
    correct_worsen = sum(
        _nonnegative_integer(row.get("correct_worsen_count"), "correct worsen")
        for row in selected
    )
    wrong_rate = wrong_improve / wrong_total
    correct_rate = correct_worsen / correct_total
    balanced = 0.5 * (wrong_rate + correct_rate)

    rng = np.random.default_rng(0x115000 + arm_index * 100 + radius)
    auc_boot = np.empty(1_000, dtype=np.float64)
    balanced_boot = np.empty(1_000, dtype=np.float64)
    for iteration in range(1_000):
        indices = rng.integers(0, MASKS_PER_RADIUS, size=MASKS_PER_RADIUS)
        sampled_deltas = [deltas[int(index)] for index in indices]
        sampled_labels = [labels[int(index)] for index in indices]
        auc_boot[iteration] = _pooled_auc(sampled_deltas, sampled_labels)
        sampled = [selected[int(index)] for index in indices]
        sampled_wrong = sum(
            _nonnegative_integer(row.get("wrong_improve_count"), "wrong improve")
            for row in sampled
        )
        sampled_correct = sum(
            _nonnegative_integer(row.get("correct_worsen_count"), "correct worsen")
            for row in sampled
        )
        balanced_boot[iteration] = 0.5 * (
            sampled_wrong / wrong_total + sampled_correct / correct_total
        )
    return {
        "radius": radius,
        "pooled_within_radius_auc": auc,
        "auc_cluster_bootstrap_95": np.quantile(
            auc_boot, [0.025, 0.975], method="linear"
        ).tolist(),
        "wrong_bit_improves_rate": wrong_rate,
        "correct_bit_worsens_rate": correct_rate,
        "balanced_direction_accuracy": balanced,
        "balanced_direction_cluster_bootstrap_95": np.quantile(
            balanced_boot, [0.025, 0.975], method="linear"
        ).tolist(),
        "direction_tie_count": sum(
            _nonnegative_integer(row.get("tie_count"), "tie count")
            for row in selected
        ),
    }


def summarize_arm(
    scalar: np.ndarray, panels: Sequence[BasePanel], *, arm_index: int
) -> dict[str, object]:
    """Measure all local directions, clustered uncertainty, and distance trend."""

    values = np.asarray(scalar, dtype=np.float64)
    expected = len(panels) * (BITS + 1)
    if values.shape != (expected,) or not np.all(np.isfinite(values)):
        raise O1C115RunError("arm scalar shape differs")
    details: list[dict[str, object]] = []
    all_distances: list[int] = []
    base_distances: list[int] = []
    base_scores: list[float] = []
    for panel in panels:
        base_score = float(values[panel.start])
        neighbor = values[panel.start + 1 : panel.start + 1 + BITS]
        delta = base_score - neighbor
        wrong = np.zeros(BITS, dtype=np.bool_)
        wrong[list(panel.wrong_bits)] = True
        auc = auc_direction(delta, wrong)
        wrong_improve_count = int(np.sum(delta[wrong] > 0.0))
        correct_worsen_count = int(np.sum(delta[~wrong] < 0.0))
        tie_count = int(np.sum(delta == 0.0))
        details.append(
            {
                "radius": panel.radius,
                "mask_index": panel.mask_index,
                "base_score": base_score,
                "auc": auc,
                "wrong_improve_count": wrong_improve_count,
                "correct_worsen_count": correct_worsen_count,
                "tie_count": tie_count,
                "false_local_minimum": bool(np.all(delta <= 0.0)),
                "delta": delta,
                "wrong_mask": wrong,
            }
        )
        all_distances.append(panel.radius)
        all_distances.extend(
            panel.radius - 1 if bit in panel.wrong_bits else panel.radius + 1
            for bit in range(BITS)
        )
        base_distances.append(panel.radius)
        base_scores.append(base_score)

    radius_rows = [
        _bootstrap_radius(details, radius=radius, arm_index=arm_index)
        for radius in RADII
    ]
    base_auc = np.asarray(
        [_number(row.get("auc"), "base AUC") for row in details],
        dtype=np.float64,
    )
    auc_matrix = base_auc.reshape(len(RADII), MASKS_PER_RADIUS)
    rng = np.random.default_rng(115)
    samples = np.empty(100_000, dtype=np.float64)
    for start in range(0, samples.size, 2_000):
        stop = min(start + 2_000, samples.size)
        indices = rng.integers(
            0,
            MASKS_PER_RADIUS,
            size=(stop - start, len(RADII), MASKS_PER_RADIUS),
        )
        selected = np.take_along_axis(
            auc_matrix[None, :, :], indices, axis=2
        )
        samples[start:stop] = np.mean(selected, axis=(1, 2))

    distances = np.asarray(all_distances, dtype=np.float64)
    base_distance_array = np.asarray(base_distances, dtype=np.float64)
    base_score_array = np.asarray(base_scores, dtype=np.float64)
    public_details = [
        {key: value for key, value in row.items() if key not in {"delta", "wrong_mask"}}
        for row in details
    ]
    return {
        "radius_metrics": radius_rows,
        "mean_within_base_auc": float(np.mean(base_auc)),
        "mean_within_base_auc_stratified_bootstrap_95": np.quantile(
            samples, [0.025, 0.975], method="linear"
        ).tolist(),
        "false_local_minimum_count": sum(
            int(bool(row["false_local_minimum"])) for row in details
        ),
        "distance_correlation": {
            "all_candidate_spearman": _pearson(
                _midranks(distances), _midranks(values)
            ),
            "all_candidate_pearson_score": _pearson(distances, values),
            "all_candidate_pearson_log_score": _pearson(
                distances, np.log(values)
            ),
            "bases_only_spearman": _pearson(
                _midranks(base_distance_array), _midranks(base_score_array)
            ),
        },
        "base_metrics": public_details,
    }


def _load_inputs(
    root: Path, config: Mapping[str, object]
) -> tuple[
    PublicTargetView,
    bytes,
    Path,
    dict[str, np.ndarray],
    dict[str, str],
]:
    inputs = _mapping(config.get("inputs"), "inputs")
    publication_path, publication_payload = _read_sealed(
        root, inputs.get("publication"), "publication"
    )
    reveal_path, reveal_payload = _read_sealed(
        root, inputs.get("historical_reveal"), "historical reveal"
    )
    semantic_path, semantic_payload = _read_sealed(
        root, inputs.get("semantic_map"), "semantic map"
    )
    _, primary_payload = _read_sealed(
        root, inputs.get("o1c113_primary_scores"), "primary decoy scores"
    )
    _, block_payload = _read_sealed(
        root,
        inputs.get("o1c113_block_rotated_scores"),
        "block decoy scores",
    )
    try:
        public = public_view_from_publication(_json(publication_payload, "publication"))
        reveal = verify_reveal(_json(reveal_payload, "historical reveal"))
        preimage = _mapping(reveal["commitment_preimage"], "commitment preimage")
        truth_key = bytes.fromhex(str(preimage["key_hex"]))
    except (KeyError, ValueError) as error:
        raise O1C115RunError("historical truth differs") from error
    if len(truth_key) != 32 or public.block_count != 8:
        raise O1C115RunError("historical target differs")
    decoys = {
        PRIMARY_CONTROL: np.frombuffer(primary_payload, dtype="<f8")
        .copy()
        .reshape(LINEAGE_COUNT, DECOY_COUNT),
        BLOCK_ROTATED_CONTROL: np.frombuffer(block_payload, dtype="<f8")
        .copy()
        .reshape(LINEAGE_COUNT, DECOY_COUNT),
    }
    hashes = {
        "publication": _sha256(publication_payload),
        "historical_reveal": _sha256(reveal_payload),
        "semantic_map": _sha256(semantic_payload),
        "o1c113_primary_scores": _sha256(primary_payload),
        "o1c113_block_rotated_scores": _sha256(block_payload),
        "publication_path": str(publication_path.relative_to(root)),
        "historical_reveal_path": str(reveal_path.relative_to(root)),
    }
    return public, truth_key, semantic_path, decoys, hashes


def load_config(
    path: str | Path = DEFAULT_CONFIG_RELATIVE, *, root: Path | None = None
) -> tuple[Mapping[str, object], bytes, Path]:
    base = (root or lab_root()).resolve(strict=True)
    requested = Path(path)
    config_path = requested if requested.is_absolute() else base / requested
    config_path = config_path.resolve(strict=True)
    if not config_path.is_relative_to(base):
        raise O1C115RunError("config escapes lab root")
    payload = _read_regular(config_path, "config")
    config = _json(payload, "config")
    panel = _mapping(config.get("panel"), "panel")
    budgets = _mapping(config.get("budgets"), "budgets")
    outputs = _mapping(config.get("outputs"), "outputs")
    sources = _mapping(config.get("sources"), "sources")
    expected = _mapping(sources.get("expected_sha256"), "source hashes")
    if (
        config.get("schema") != CONFIG_SCHEMA
        or config.get("attempt_id") != ATTEMPT_ID
        or config.get("claim_level") != "CONSUMED_RETROSPECTIVE_DIAGNOSTIC"
        or panel.get("domain") != DOMAIN.decode("ascii")
        or panel.get("radii") != list(RADII)
        or panel.get("masks_per_radius") != MASKS_PER_RADIUS
        or panel.get("neighbors_per_base") != BITS
        or panel.get("mask_manifest_sha256") != MASK_MANIFEST_SHA256
        or budgets.get("maximum_wall_seconds") != 120
        or budgets.get("maximum_peak_rss_bytes") != 1_073_741_824
        or budgets.get("maximum_solver_calls") != 0
        or budgets.get("maximum_page_burns") != 0
        or budgets.get("maximum_fresh_targets") != 0
        or outputs.get("authoritative_result") != str(DEFAULT_RESULT_RELATIVE)
    ):
        raise O1C115RunError("frozen O1C-0115 config differs")
    for name in ("o1c113_core", "runner"):
        source_path = _relative_path(base, sources.get(name), f"source.{name}")
        if _sha256(_read_regular(source_path, name)) != _digest(
            expected.get(name), name
        ):
            raise O1C115RunError(f"source.{name} differs")
    return config, payload, config_path


def _peak_rss_bytes() -> int:
    peak = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return peak if sys.platform == "darwin" else peak * 1024


def _interval_contains_half(row: Mapping[str, object]) -> bool:
    raw = row.get("auc_cluster_bootstrap_95")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        raise O1C115RunError("AUC interval differs")
    values = tuple(raw)
    if len(values) != 2:
        raise O1C115RunError("AUC interval differs")
    return _number(values[0], "AUC lower") <= 0.5 <= _number(
        values[1], "AUC upper"
    )


def run_o1c115(
    config_path: str | Path = DEFAULT_CONFIG_RELATIVE,
    *,
    root: Path | None = None,
    timestamp: str | None = None,
) -> Path:
    """Reproduce the fixed 40-base, 10,280-candidate diagnostic."""

    base = (root or lab_root()).resolve(strict=True)
    config, config_payload, resolved_config = load_config(config_path, root=base)
    budgets = _mapping(config["budgets"], "budgets")
    started_utc = datetime.now(timezone.utc)
    wall_start = time.perf_counter()
    cpu_start = time.process_time()

    public, truth_key, semantic_path, decoys, input_hashes = _load_inputs(
        base, config
    )
    registry: Registry = load_page23_registry(base)
    scope = tuple(
        sorted(
            set(required_forward_variables(registry, PRIMARY_CONTROL))
            | set(required_forward_variables(registry, BLOCK_ROTATED_CONTROL))
        )
    )
    runtime = build_forward_runtime(semantic_path, scope)
    keys, panels = candidate_panel(truth_key)
    packed = evaluate_candidate_assignments(runtime, keys, public)
    if packed.candidate_count != len(keys) or packed.variables != scope:
        raise O1C115RunError("candidate assignment panel differs")

    arm_results: dict[str, object] = {}
    score_payloads: dict[str, bytes] = {}
    for arm_index, control in enumerate(CONTROLS):
        lineage = score_assignments(packed, registry, control)
        scalar = inverse_prefix_scalar(lineage, decoys[control])
        score_payloads[control] = np.ascontiguousarray(
            scalar, dtype="<f8"
        ).tobytes(order="C")
        arm_results[control] = summarize_arm(
            scalar, panels, arm_index=arm_index
        )

    primary = cast(Mapping[str, object], arm_results[PRIMARY_CONTROL])
    classification = NULL_CLASSIFICATION
    wall_seconds = time.perf_counter() - wall_start
    cpu_seconds = time.process_time() - cpu_start
    peak_rss_bytes = _peak_rss_bytes()
    maximum_wall = _positive_integer(
        budgets.get("maximum_wall_seconds"), "wall budget"
    )
    maximum_rss = _positive_integer(
        budgets.get("maximum_peak_rss_bytes"), "RSS budget"
    )
    resource_compliant = wall_seconds <= maximum_wall and peak_rss_bytes <= maximum_rss
    scientific_classification = classification
    if not resource_compliant:
        classification = RESOURCE_CLASSIFICATION

    mask_rows, mask_payload = mask_manifest()
    result = {
        "schema": RESULT_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": classification,
        "scientific_classification": scientific_classification,
        "hypothesis": config["hypothesis"],
        "config_sha256": _sha256(config_payload),
        "inputs": input_hashes,
        "panel": {
            "domain": DOMAIN.decode("ascii"),
            "radii": list(RADII),
            "masks_per_radius": MASKS_PER_RADIUS,
            "base_count": len(panels),
            "candidate_count": len(keys),
            "unique_candidate_count": len(set(keys)),
            "union_variable_count": len(scope),
            "mask_manifest_sha256": _sha256(mask_payload),
        },
        "arms": arm_results,
        "decision": {
            "primary_mean_within_base_auc": primary["mean_within_base_auc"],
            "all_fixed_radius_auc_intervals_include_half": all(
                _interval_contains_half(row)
                for row in cast(Sequence[Mapping[str, object]], primary["radius_metrics"])
            ),
            "scalar_is_candidate_verifier_not_inverse_gradient": True,
        },
        "resource": {
            "compliant": resource_compliant,
            "wall_seconds": wall_seconds,
            "cpu_seconds": cpu_seconds,
            "peak_rss_bytes": peak_rss_bytes,
            "budget_wall_seconds": maximum_wall,
            "budget_peak_rss_bytes": maximum_rss,
            "solver_calls": 0,
            "page_burns": 0,
            "fresh_targets": 0,
            "gpu_calls": 0,
            "mps_calls": 0,
        },
        "claim_boundary": {
            "historical_truth_consumed": True,
            "prospective_test": False,
            "attacker_valid_key_recovery": False,
            "attacker_valid_recovered_bits": 0,
            "posterior_or_entropy_claim": False,
            "page23_unburned": True,
        },
        "next_action": config["next_action"],
        "started_utc": started_utc.isoformat(),
        "completed_utc": datetime.now(timezone.utc).isoformat(),
    }

    stamp = timestamp or datetime.now().astimezone().strftime(
        "%Y%m%d_%H%M%S_%f"
    )
    capsule = base / "runs" / f"{stamp}_{CAPSULE_SLUG}"
    if capsule.exists():
        raise O1C115RunError("capsule already exists")
    capsule.mkdir(parents=True)
    _atomic_new(capsule / "config.json", config_payload)
    _atomic_new(capsule / "mask-manifest.json", mask_payload)
    for control, score_payload in score_payloads.items():
        _atomic_new(capsule / f"{control}-scalar.f64le", score_payload)
    result_payload = canonical_json_bytes(result)
    _atomic_new(capsule / "result.json", result_payload)
    _atomic_new(
        capsule / "resource.json",
        canonical_json_bytes(
            {
                "schema": RESOURCE_SCHEMA,
                "attempt_id": ATTEMPT_ID,
                **cast(Mapping[str, object], result["resource"]),
            }
        ),
    )
    _atomic_new(
        capsule / "command.txt",
        (
            "PYTHONPATH=src .venv/bin/python -m "
            "o1_crypto_lab.o1c115_boundary_landscape_run "
            f"--config {resolved_config.relative_to(base)}\n"
        ).encode("utf-8"),
    )
    _atomic_new(
        capsule / "RUN.md",
        (
            f"# {ATTEMPT_ID}\n\n"
            f"Classification: `{classification}`\n\n"
            f"Primary mean within-base AUC: "
            f"`{_number(primary.get('mean_within_base_auc'), 'mean AUC'):.9f}`.\n\n"
            "The historical exact-key basin does not provide transferable "
            "one-bit direction. Page 23 remained unburned.\n"
        ).encode("utf-8"),
    )
    _atomic_new(capsule / "artifacts.sha256", _manifest(capsule))
    _atomic_new(base / DEFAULT_RESULT_RELATIVE, result_payload)
    for path in sorted(item for item in capsule.rglob("*") if item.is_file()):
        path.chmod(0o444)
    _ = mask_rows
    return capsule


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_RELATIVE))
    arguments = parser.parse_args(argv)
    print(run_o1c115(arguments.config))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "ATTEMPT_ID",
    "CAPSULE_SLUG",
    "DEFAULT_CONFIG_RELATIVE",
    "DEFAULT_RESULT_RELATIVE",
    "DOMAIN",
    "MASKS_PER_RADIUS",
    "MASK_MANIFEST_SHA256",
    "NULL_CLASSIFICATION",
    "O1C115RunError",
    "RADII",
    "auc_direction",
    "candidate_panel",
    "inverse_prefix_scalar",
    "load_config",
    "make_mask",
    "mask_manifest",
    "run_o1c115",
    "summarize_arm",
]
