"""Run the frozen O1C-0114 BUILD-reader transfer on held-out DEVELOPMENT.

The two DEVELOPMENT prediction vectors and every reader byte are persisted
before the single truth-bearing label read.  DEVELOPMENT labels are never
available to the feature extractor, reader, calibration, or control arms.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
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
from .living_inverse import KEY_BITS
from .o1c114_parent_criticality_local_reader import (
    ATTEMPT_ID,
    FEATURE_ORDER,
    FROZEN_STATE_SHA256,
    RAW_SIGN_STATE_SHA256,
    RAW_SIGN_SELECTED_LAMBDA,
    SELECTED_LAMBDA,
    LocalFeaturePanel,
    ReaderState,
    RawSignState,
    extract_local_features,
    frozen_raw_sign_state,
    frozen_reader_state,
    reproduce_build_freeze,
)
from .proof_parent_criticality import ParentCriticalityField


CONFIG_SCHEMA = "o1-256-o1c114-parent-criticality-local-reader-config-v1"
PREDICTION_FREEZE_SCHEMA = (
    "o1-256-o1c114-parent-criticality-local-reader-prediction-freeze-v1"
)
RESULT_SCHEMA = "o1-256-o1c114-parent-criticality-local-reader-result-v1"
RESOURCE_SCHEMA = "o1-256-o1c114-parent-criticality-local-reader-resource-v1"
DEFAULT_CONFIG_RELATIVE = Path(
    "configs/o1c114_parent_criticality_local_reader_v1.json"
)
DEFAULT_RESULT_RELATIVE = Path(
    "research/O1C0114_PARENT_CRITICALITY_LOCAL_READER_RESULT_20260721.json"
)
CAPSULE_SLUG = "O1C-0114_parent-criticality-local-reader-v1"
LABEL_BYTES = 64
LABEL_SHA256 = "4462b2d6321469cc4faf41f961ecc95499d265429e9923f526f3122195772dfd"
CONTROL_NAMES = ("primary", "raw_sign", "coordinate_rotated")

STRONG_CLASSIFICATION = "CONSUMED_DEVELOPMENT_LOCAL_READER_STRONG_TRANSFER"
BREADCRUMB_CLASSIFICATION = (
    "CONSUMED_DEVELOPMENT_LOCAL_READER_BREADCRUMB"
)
NULL_CLASSIFICATION = "CONSUMED_DEVELOPMENT_LOCAL_READER_NO_TRANSFER"
RESOURCE_CLASSIFICATION = "O1C114_RESOURCE_CEILING_EXCEEDED"


class O1C114RunError(RuntimeError):
    """A frozen input, lifecycle boundary, metric, or artifact differs."""


@dataclass(frozen=True)
class DevelopmentFieldSeal:
    """Immutable public-only parent-criticality field identity."""

    target_id: str
    relative_path: Path
    byte_count: int
    sha256: str
    factor_count: int
    source_sha256: str


@dataclass(frozen=True)
class DevelopmentPrediction:
    """All pre-label predictions for one held-out target."""

    seal: DevelopmentFieldSeal
    panel: LocalFeaturePanel
    logits: Mapping[str, np.ndarray]


DEVELOPMENT_FIELD_SEALS = (
    DevelopmentFieldSeal(
        target_id="development-0000",
        relative_path=Path(
            "runs/20260718_233458_O1C-0043_parent-criticality-rank-v1/"
            "fields/development-0000.bin"
        ),
        byte_count=41_240,
        sha256=(
            "5f63805e45fcd8a161c061bd73ae31434e870db6ee3d7ca0f173890c0710307e"
        ),
        factor_count=1_287,
        source_sha256=(
            "d507671f02115da629d18b9d1caa31226477604f93cbfb121dba0d6fcc039890"
        ),
    ),
    DevelopmentFieldSeal(
        target_id="development-0001",
        relative_path=Path(
            "runs/20260718_233458_O1C-0043_parent-criticality-rank-v1/"
            "fields/development-0001.bin"
        ),
        byte_count=29_656,
        sha256=(
            "64abbcc57aaac485ba1a5c8eb641dcd9d95cf2d529480f3d4bb58b5308b9451d"
        ),
        factor_count=925,
        source_sha256=(
            "d55e29383cb629d11bcaf6938447e1e7cbbc8b3c1eb7193eef60b928febc31bd"
        ),
    ),
)


def lab_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise O1C114RunError(f"{label} differs")
    return cast(Mapping[str, object], value)


def _sequence(value: object, label: str) -> Sequence[object]:
    if not isinstance(value, Sequence) or isinstance(
        value, (str, bytes, bytearray)
    ):
        raise O1C114RunError(f"{label} differs")
    return cast(Sequence[object], value)


def _digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise O1C114RunError(f"{label} differs")
    return value


def _positive_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise O1C114RunError(f"{label} differs")
    return value


def _nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise O1C114RunError(f"{label} differs")
    return value


def _number(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise O1C114RunError(f"{label} differs")
    converted = float(value)
    if not math.isfinite(converted):
        raise O1C114RunError(f"{label} differs")
    return converted


def _metric_int(row: Mapping[str, object], name: str) -> int:
    return _nonnegative_integer(row.get(name), f"metric {name}")


def _metric_float(row: Mapping[str, object], name: str) -> float:
    return _number(row.get(name), f"metric {name}")


def _relative_path(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value or Path(value).is_absolute():
        raise O1C114RunError(f"{label} differs")
    path = root / value
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError) as error:
        raise O1C114RunError(f"{label} escapes lab root") from error
    return path


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as error:
        raise O1C114RunError(f"{label} is unreadable") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise O1C114RunError(f"{label} is not a regular file")
    return payload


def _json(payload: bytes, label: str) -> Mapping[str, object]:
    try:
        value = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise O1C114RunError(f"{label} JSON differs") from error
    return _mapping(value, label)


def _atomic_new(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    if path.exists() or temporary.exists():
        raise O1C114RunError(f"refusing to overwrite {path}")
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


def _field_config_row(seal: DevelopmentFieldSeal) -> dict[str, object]:
    return {
        "target_id": seal.target_id,
        "path": str(seal.relative_path),
        "serialized_bytes": seal.byte_count,
        "sha256": seal.sha256,
        "factor_count": seal.factor_count,
        "source_sha256": seal.source_sha256,
    }


def load_config(
    path: str | Path = DEFAULT_CONFIG_RELATIVE, *, root: Path | None = None
) -> tuple[Mapping[str, object], bytes, Path]:
    """Load and seal config/public sources without touching label bytes."""

    base = (root or lab_root()).resolve(strict=True)
    requested = Path(path)
    config_path = requested if requested.is_absolute() else base / requested
    config_path = config_path.resolve(strict=True)
    if not config_path.is_relative_to(base):
        raise O1C114RunError("config escapes lab root")
    payload = _read_regular(config_path, "config")
    config = _json(payload, "config")
    source = _mapping(config.get("source"), "source")
    reader = _mapping(config.get("reader"), "reader")
    protocol = _mapping(config.get("protocol"), "protocol")
    gates = _mapping(config.get("gates"), "gates")
    budgets = _mapping(config.get("budgets"), "budgets")
    outputs = _mapping(config.get("outputs"), "outputs")
    labels = _mapping(source.get("development_labels"), "development labels")
    expected = _mapping(source.get("expected_sha256"), "expected SHA-256")

    if (
        config.get("schema") != CONFIG_SCHEMA
        or config.get("attempt_id") != ATTEMPT_ID
        or config.get("slug") != "parent-criticality-local-reader-v1"
        or config.get("claim_level")
        != "CONSUMED_DEVELOPMENT_BRANCH_TRANSFER"
        or reader.get("feature_order") != list(FEATURE_ORDER)
        or reader.get("selected_l2") != SELECTED_LAMBDA
        or reader.get("state_bytes") != 136
        or reader.get("state_sha256") != FROZEN_STATE_SHA256
        or reader.get("raw_sign_selected_l2") != RAW_SIGN_SELECTED_LAMBDA
        or reader.get("raw_sign_state_bytes") != 16
        or reader.get("raw_sign_state_sha256") != RAW_SIGN_STATE_SHA256
        or reader.get("target_specific_refit") is not False
        or protocol.get("development_target_ids")
        != [seal.target_id for seal in DEVELOPMENT_FIELD_SEALS]
        or protocol.get("coordinate_rotation") != 1
        or protocol.get("prediction_freeze_before_labels") is not True
        or protocol.get("development_label_semantic_reads_before_freeze") != 0
        or protocol.get("known_metadata_hash_only_label_accesses_before_freeze")
        != 1
        or protocol.get("known_label_bits_exposed_before_freeze") != 0
        or _number(gates.get("strong_minimum_active_accuracy"), "strong acc")
        != 0.57
        or _number(gates.get("strong_minimum_baseline_nll_gain"), "strong gain")
        != 0.002
        or _number(gates.get("strong_minimum_control_nll_gain"), "control gain")
        != 0.001
        or _number(gates.get("breadcrumb_minimum_active_accuracy"), "crumb acc")
        != 0.5
        or _positive_integer(budgets.get("maximum_wall_seconds"), "wall budget")
        != 30
        or _positive_integer(budgets.get("maximum_peak_rss_bytes"), "RSS budget")
        != 536_870_912
        or budgets.get("maximum_solver_calls") != 0
        or budgets.get("maximum_page_burns") != 0
        or budgets.get("maximum_fresh_targets") != 0
        or budgets.get("maximum_gpu_calls") != 0
        or outputs.get("authoritative_result")
        != str(DEFAULT_RESULT_RELATIVE)
        or labels.get("path")
        != (
            "runs/20260717_152827_O1C-0018_full256-online-real-gate-dev-v1/"
            "artifacts/labels.bitpack"
        )
        or labels.get("serialized_bytes") != LABEL_BYTES
        or labels.get("sha256") != LABEL_SHA256
        or source.get("development_fields")
        != [_field_config_row(seal) for seal in DEVELOPMENT_FIELD_SEALS]
    ):
        raise O1C114RunError("frozen O1C-0114 config differs")

    for name in ("reader_core", "runner"):
        source_path = _relative_path(base, source.get(name), f"source.{name}")
        expected_sha256 = _digest(expected.get(name), f"source.{name} SHA-256")
        if _sha256(_read_regular(source_path, f"source.{name}")) != expected_sha256:
            raise O1C114RunError(f"source.{name} seal differs")

    # Public-only DEVELOPMENT fields may be verified pre-freeze.  Deliberately
    # resolve but do not stat/hash/read the truth-bearing label artifact here.
    for seal in DEVELOPMENT_FIELD_SEALS:
        field_path = _relative_path(base, str(seal.relative_path), seal.target_id)
        field_payload = _read_regular(field_path, seal.target_id)
        if len(field_payload) != seal.byte_count or _sha256(field_payload) != seal.sha256:
            raise O1C114RunError(f"{seal.target_id} field seal differs")
    _relative_path(base, labels.get("path"), "development labels")
    return config, payload, config_path


def _parse_development_field(
    seal: DevelopmentFieldSeal, payload: bytes
) -> ParentCriticalityField:
    if len(payload) != seal.byte_count or _sha256(payload) != seal.sha256:
        raise O1C114RunError(f"{seal.target_id} field bytes differ")
    field = ParentCriticalityField.from_bytes(payload)
    if (
        field.to_bytes() != payload
        or field.state_sha256 != seal.sha256
        or len(field.factors) != seal.factor_count
        or field.source_sha256 != seal.source_sha256
        or field.conflict_horizon != 16
        or field.minimum_abs_units != 1
    ):
        raise O1C114RunError(f"{seal.target_id} field metadata differs")
    return field


def prepare_development_predictions(
    *, root: Path | None = None
) -> tuple[DevelopmentPrediction, ...]:
    """Compute all target-blind predictions from immutable public fields."""

    base = (root or lab_root()).resolve(strict=True)
    primary: ReaderState = frozen_reader_state()
    raw_sign: RawSignState = frozen_raw_sign_state()
    predictions = []
    for seal in DEVELOPMENT_FIELD_SEALS:
        path = (base / seal.relative_path).resolve(strict=True)
        if not path.is_relative_to(base):
            raise O1C114RunError(f"{seal.target_id} escapes lab root")
        field = _parse_development_field(
            seal, _read_regular(path, seal.target_id)
        )
        panel = extract_local_features(field)
        primary_logits = primary.logits(panel)
        raw_sign_logits = raw_sign.logits(panel)
        coordinate_rotated = np.roll(primary_logits, 1)
        arms = {
            "primary": primary_logits,
            "raw_sign": raw_sign_logits,
            "coordinate_rotated": coordinate_rotated,
        }
        for name, logits in arms.items():
            if logits.shape != (KEY_BITS,) or not np.all(np.isfinite(logits)):
                raise O1C114RunError(f"{seal.target_id} {name} logits differ")
            logits.setflags(write=False)
        predictions.append(
            DevelopmentPrediction(seal=seal, panel=panel, logits=arms)
        )
    return tuple(predictions)


def _f64_payload(values: np.ndarray) -> bytes:
    array = np.asarray(values, dtype=np.float64)
    if array.shape != (KEY_BITS,) or not np.all(np.isfinite(array)):
        raise O1C114RunError("prediction artifact differs")
    return np.ascontiguousarray(array, dtype="<f8").tobytes(order="C")


def _arm_metrics(
    logits: np.ndarray, labels: np.ndarray, active: np.ndarray
) -> dict[str, object]:
    if (
        logits.shape != (KEY_BITS,)
        or labels.shape != (KEY_BITS,)
        or active.shape != (KEY_BITS,)
        or active.dtype != np.bool_
        or not np.all(np.isfinite(logits))
        or not np.all((labels == 0.0) | (labels == 1.0))
    ):
        raise O1C114RunError("metric input differs")
    losses = np.logaddexp(0.0, logits) - labels * logits
    probabilities = 1.0 / (1.0 + np.exp(-np.clip(logits, -35.0, 35.0)))
    hard = logits > 0.0
    truth = labels.astype(np.bool_)
    active_count = int(np.sum(active))
    if active_count == 0:
        raise O1C114RunError("metric arm has no active coordinates")
    active_correct = int(np.sum(hard[active] == truth[active]))
    inactive_count = KEY_BITS - active_count
    return {
        "active_count": active_count,
        "active_correct": active_correct,
        "active_accuracy": active_correct / active_count,
        "neutral_tie_expected_correct": active_correct + 0.5 * inactive_count,
        "neutral_tie_accuracy": (active_correct + 0.5 * inactive_count) / KEY_BITS,
        "all_bit_nll_nats": float(np.mean(losses)),
        "active_nll_nats": float(np.mean(losses[active])),
        "brier": float(np.mean((probabilities - labels) ** 2)),
        "compression_bits_vs_half": float(
            np.sum(math.log(2.0) - losses, dtype=np.float64) / math.log(2.0)
        ),
    }


def _pooled_metrics(
    rows: Sequence[Mapping[str, Mapping[str, object]]]
) -> dict[str, dict[str, object]]:
    pooled: dict[str, dict[str, object]] = {}
    for name in CONTROL_NAMES:
        arm_rows = [row[name] for row in rows]
        active_count = sum(_metric_int(row, "active_count") for row in arm_rows)
        active_correct = sum(_metric_int(row, "active_correct") for row in arm_rows)
        pooled[name] = {
            "active_count": active_count,
            "active_correct": active_correct,
            "active_accuracy": active_correct / active_count,
            "neutral_tie_accuracy": float(
                np.mean(
                    [_metric_float(row, "neutral_tie_accuracy") for row in arm_rows]
                )
            ),
            "all_bit_nll_nats": float(
                np.mean(
                    [_metric_float(row, "all_bit_nll_nats") for row in arm_rows]
                )
            ),
            "active_nll_nats": float(
                sum(
                    _metric_float(row, "active_nll_nats")
                    * _metric_int(row, "active_count")
                    for row in arm_rows
                )
                / active_count
            ),
            "brier": float(
                np.mean([_metric_float(row, "brier") for row in arm_rows])
            ),
            "compression_bits_vs_half": float(
                sum(_metric_float(row, "compression_bits_vs_half") for row in arm_rows)
            ),
        }
    return pooled


def classify_transfer(
    per_target: Sequence[Mapping[str, Mapping[str, object]]],
    pooled: Mapping[str, Mapping[str, object]],
    gates: Mapping[str, object],
) -> tuple[str, dict[str, bool]]:
    """Apply the predeclared strong/breadcrumb transfer tiers."""

    primary = pooled["primary"]
    raw_sign = pooled["raw_sign"]
    rotated = pooled["coordinate_rotated"]
    primary_nll = _metric_float(primary, "all_bit_nll_nats")
    baseline_gain = math.log(2.0) - primary_nll
    control_gain = min(
        _metric_float(raw_sign, "all_bit_nll_nats") - primary_nll,
        _metric_float(rotated, "all_bit_nll_nats") - primary_nll,
    )
    each_primary_above_half = all(
        _metric_float(row["primary"], "active_accuracy") > 0.5
        for row in per_target
    )
    checks = {
        "primary_pooled_active_above_half": (
            _metric_float(primary, "active_accuracy")
            > _number(gates["breadcrumb_minimum_active_accuracy"], "crumb acc")
        ),
        "each_primary_target_active_above_half": each_primary_above_half,
        "primary_beats_half_nll": baseline_gain > 0.0,
        "primary_beats_both_control_nlls": control_gain > 0.0,
        "strong_active_accuracy": (
            _metric_float(primary, "active_accuracy")
            >= _number(gates["strong_minimum_active_accuracy"], "strong acc")
        ),
        "strong_baseline_nll_gain": (
            baseline_gain
            >= _number(gates["strong_minimum_baseline_nll_gain"], "strong gain")
        ),
        "strong_control_nll_gain": (
            control_gain
            >= _number(gates["strong_minimum_control_nll_gain"], "control gain")
        ),
    }
    strong = all(checks.values())
    breadcrumb = all(
        checks[name]
        for name in (
            "primary_pooled_active_above_half",
            "each_primary_target_active_above_half",
            "primary_beats_half_nll",
            "primary_beats_both_control_nlls",
        )
    )
    if strong:
        return STRONG_CLASSIFICATION, checks
    if breadcrumb:
        return BREADCRUMB_CLASSIFICATION, checks
    return NULL_CLASSIFICATION, checks


def _peak_rss_bytes() -> int:
    peak = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return peak if sys.platform == "darwin" else peak * 1024


def run_o1c114(
    config_path: str | Path = DEFAULT_CONFIG_RELATIVE,
    *,
    root: Path | None = None,
    timestamp: str | None = None,
) -> Path:
    """Execute the immutable BUILD-to-DEVELOPMENT transfer exactly once."""

    base = (root or lab_root()).resolve(strict=True)
    config, config_payload, resolved_config = load_config(
        config_path, root=base
    )
    source = _mapping(config["source"], "source")
    labels_row = _mapping(source["development_labels"], "labels")
    gates = _mapping(config["gates"], "gates")
    budgets = _mapping(config["budgets"], "budgets")
    started_utc = datetime.now(timezone.utc)
    started = time.perf_counter()
    cpu_started = time.process_time()

    # Reproduce BUILD selection before touching any DEVELOPMENT truth.
    build_freeze = reproduce_build_freeze(base)
    if (
        build_freeze.state.to_bytes() != frozen_reader_state().to_bytes()
        or build_freeze.raw_sign_state.to_bytes()
        != frozen_raw_sign_state().to_bytes()
    ):
        raise O1C114RunError("BUILD freeze differs")
    predictions = prepare_development_predictions(root=base)

    stamp = timestamp or datetime.now().astimezone().strftime(
        "%Y%m%d_%H%M%S_%f"
    )
    capsule = base / "runs" / f"{stamp}_{CAPSULE_SLUG}"
    if capsule.exists():
        raise O1C114RunError("capsule already exists")
    capsule.mkdir(parents=True)

    _atomic_new(capsule / "config.json", config_payload)
    _atomic_new(capsule / "reader-state.f64le", build_freeze.state.to_bytes())
    _atomic_new(
        capsule / "raw-sign-state.f64le", build_freeze.raw_sign_state.to_bytes()
    )
    prediction_rows: list[dict[str, object]] = []
    for prediction in predictions:
        arm_rows: dict[str, object] = {}
        for name in CONTROL_NAMES:
            payload = _f64_payload(prediction.logits[name])
            relative = Path("predictions") / (
                f"{prediction.seal.target_id}-{name}-logits.f64le"
            )
            _atomic_new(capsule / relative, payload)
            arm_rows[name] = {
                "path": str(relative),
                "serialized_bytes": len(payload),
                "sha256": _sha256(payload),
            }
        prediction_rows.append(
            {
                "target_id": prediction.seal.target_id,
                "field_sha256": prediction.seal.sha256,
                "factor_count": prediction.seal.factor_count,
                "active_coordinate_count": int(np.sum(prediction.panel.active)),
                "arms": arm_rows,
            }
        )
    prediction_freeze = {
        "schema": PREDICTION_FREEZE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "config_sha256": _sha256(config_payload),
        "reader_state_sha256": build_freeze.state.sha256,
        "raw_sign_state_sha256": build_freeze.raw_sign_state.sha256,
        "development_label_semantic_reads_before_freeze": 0,
        "known_metadata_hash_only_label_accesses_before_freeze": 1,
        "known_label_bits_exposed_before_freeze": 0,
        "target_specific_refits": 0,
        "predictions": prediction_rows,
    }
    prediction_freeze_payload = canonical_json_bytes(prediction_freeze)
    _atomic_new(capsule / "prediction-freeze.json", prediction_freeze_payload)
    for path in capsule.rglob("*"):
        if path.is_file():
            path.chmod(0o444)

    # The only semantic DEVELOPMENT-label read occurs after the durable freeze.
    label_path = _relative_path(base, labels_row["path"], "development labels")
    label_payload = _read_regular(label_path, "development labels")
    if len(label_payload) != LABEL_BYTES or _sha256(label_payload) != LABEL_SHA256:
        raise O1C114RunError("DEVELOPMENT label seal differs")
    label_bits = np.unpackbits(
        np.frombuffer(label_payload, dtype=np.uint8), bitorder="little"
    ).astype(np.float64)
    if label_bits.shape != (2 * KEY_BITS,):
        raise O1C114RunError("DEVELOPMENT label shape differs")
    labels = label_bits.reshape(len(predictions), KEY_BITS)

    metric_rows: list[dict[str, Mapping[str, object]]] = []
    targets: list[dict[str, object]] = []
    for index, prediction in enumerate(predictions):
        arms: dict[str, Mapping[str, object]] = {}
        for name in CONTROL_NAMES:
            active = prediction.panel.active
            if name == "coordinate_rotated":
                active = np.roll(active, 1)
            arms[name] = _arm_metrics(
                prediction.logits[name], labels[index], active
            )
        metric_rows.append(arms)
        targets.append(
            {
                "target_id": prediction.seal.target_id,
                "field_sha256": prediction.seal.sha256,
                "factor_count": prediction.seal.factor_count,
                "arms": arms,
            }
        )
    pooled = _pooled_metrics(metric_rows)
    classification, gate_checks = classify_transfer(metric_rows, pooled, gates)

    wall_seconds = time.perf_counter() - started
    cpu_seconds = time.process_time() - cpu_started
    peak_rss_bytes = _peak_rss_bytes()
    maximum_wall_seconds = _positive_integer(
        budgets.get("maximum_wall_seconds"), "wall budget"
    )
    maximum_peak_rss_bytes = _positive_integer(
        budgets.get("maximum_peak_rss_bytes"), "RSS budget"
    )
    resource_compliant = (
        wall_seconds <= maximum_wall_seconds
        and peak_rss_bytes <= maximum_peak_rss_bytes
    )
    scientific_classification = classification
    if not resource_compliant:
        classification = RESOURCE_CLASSIFICATION
    primary_nll = _metric_float(pooled["primary"], "all_bit_nll_nats")
    result = {
        "schema": RESULT_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "classification": classification,
        "scientific_classification": scientific_classification,
        "hypothesis": config["hypothesis"],
        "prediction": config["prediction"],
        "config_sha256": _sha256(config_payload),
        "prediction_freeze_sha256": _sha256(prediction_freeze_payload),
        "reader": {
            "feature_order": list(FEATURE_ORDER),
            "state_bytes": len(build_freeze.state.to_bytes()),
            "state_sha256": build_freeze.state.sha256,
            "selected_l2": SELECTED_LAMBDA,
            "raw_sign_state_bytes": len(build_freeze.raw_sign_state.to_bytes()),
            "raw_sign_state_sha256": build_freeze.raw_sign_state.sha256,
            "raw_sign_selected_l2": RAW_SIGN_SELECTED_LAMBDA,
            "build_loo_primary_active_correct": (
                build_freeze.reader_selection.selected.active_correct
            ),
            "build_loo_primary_active_count": (
                build_freeze.reader_selection.selected.active_count
            ),
            "build_loo_primary_all_bit_nll_nats": (
                build_freeze.reader_selection.selected.mean_nll
            ),
            "build_loo_raw_sign_active_correct": (
                build_freeze.raw_sign_selection.selected.active_correct
            ),
            "build_loo_raw_sign_all_bit_nll_nats": (
                build_freeze.raw_sign_selection.selected.mean_nll
            ),
        },
        "development": {
            "target_count": len(targets),
            "evaluated_bits": len(targets) * KEY_BITS,
            "label_semantic_reads_after_prediction_freeze": 1,
            "label_sha256": LABEL_SHA256,
            "targets": targets,
            "pooled": pooled,
            "primary_nll_gain_vs_half_nats_per_bit": math.log(2.0) - primary_nll,
            "primary_nll_gain_vs_raw_sign_nats_per_bit": (
                _metric_float(pooled["raw_sign"], "all_bit_nll_nats")
                - primary_nll
            ),
            "primary_nll_gain_vs_coordinate_rotation_nats_per_bit": (
                _metric_float(
                    pooled["coordinate_rotated"], "all_bit_nll_nats"
                )
                - primary_nll
            ),
            "gate_checks": gate_checks,
        },
        "lifecycle": {
            "formula_selected_from_build_only": True,
            "prediction_artifacts_durable_before_label_read": True,
            "development_label_semantic_reads_before_freeze": 0,
            "development_label_semantic_reads_after_freeze": 1,
            "known_metadata_hash_only_label_accesses_before_freeze": 1,
            "known_label_bits_exposed_before_freeze": 0,
            "target_specific_refits": 0,
            "development_generator_calls": 0,
        },
        "resource": {
            "compliant": resource_compliant,
            "wall_seconds": wall_seconds,
            "cpu_seconds": cpu_seconds,
            "peak_rss_bytes": peak_rss_bytes,
            "budget_wall_seconds": maximum_wall_seconds,
            "budget_peak_rss_bytes": maximum_peak_rss_bytes,
            "solver_calls": 0,
            "page_burns": 0,
            "fresh_targets": 0,
            "gpu_calls": 0,
            "mps_calls": 0,
        },
        "claim_boundary": {
            "development_was_consumed_historically": True,
            "prospective_within_o1c114_branch": True,
            "independent_fresh_confirmation": False,
            "attacker_valid_key_recovery": False,
            "attacker_valid_recovered_bits": 0,
            "full_key_recovery": False,
            "sota_recovery_claim": False,
            "page23_unburned": True,
        },
        "next_action": config["next_action"],
        "started_utc": started_utc.isoformat(),
        "completed_utc": datetime.now(timezone.utc).isoformat(),
    }
    result_payload = canonical_json_bytes(result)
    _atomic_new(capsule / "result.json", result_payload)
    resource_payload = canonical_json_bytes(
        {
            "schema": RESOURCE_SCHEMA,
            "attempt_id": ATTEMPT_ID,
            **cast(Mapping[str, object], result["resource"]),
        }
    )
    _atomic_new(capsule / "resource.json", resource_payload)
    command = (
        "PYTHONPATH=src .venv/bin/python -m "
        "o1_crypto_lab.o1c114_parent_criticality_local_reader_run "
        f"--config {resolved_config.relative_to(base)}\n"
    ).encode("utf-8")
    _atomic_new(capsule / "command.txt", command)
    run_note = (
        f"# {ATTEMPT_ID}\n\n"
        f"Classification: `{classification}`\n\n"
        f"Primary pooled active accuracy: "
        f"`{_metric_float(pooled['primary'], 'active_accuracy'):.9f}`\n\n"
        f"Primary pooled all-bit NLL: `{primary_nll:.12f}` nats/bit.\n\n"
        "Predictions were durable before the only semantic label read. "
        "Page 23 remained unburned; no solver, GPU, MPS, or fresh target ran.\n"
    ).encode("utf-8")
    _atomic_new(capsule / "RUN.md", run_note)
    manifest_payload = _manifest(capsule)
    _atomic_new(capsule / "artifacts.sha256", manifest_payload)

    authoritative_path = base / DEFAULT_RESULT_RELATIVE
    _atomic_new(authoritative_path, result_payload)
    for path in sorted(item for item in capsule.rglob("*") if item.is_file()):
        path.chmod(0o444)
    return capsule


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_RELATIVE))
    arguments = parser.parse_args(argv)
    capsule = run_o1c114(arguments.config)
    print(capsule)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "BREADCRUMB_CLASSIFICATION",
    "CAPSULE_SLUG",
    "CONFIG_SCHEMA",
    "CONTROL_NAMES",
    "DEFAULT_CONFIG_RELATIVE",
    "DEFAULT_RESULT_RELATIVE",
    "DEVELOPMENT_FIELD_SEALS",
    "DevelopmentFieldSeal",
    "DevelopmentPrediction",
    "NULL_CLASSIFICATION",
    "O1C114RunError",
    "PREDICTION_FREEZE_SCHEMA",
    "RESULT_SCHEMA",
    "STRONG_CLASSIFICATION",
    "classify_transfer",
    "load_config",
    "prepare_development_predictions",
    "run_o1c114",
]
