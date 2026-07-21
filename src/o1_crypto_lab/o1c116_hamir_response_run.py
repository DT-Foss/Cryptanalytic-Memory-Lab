"""Formal BUILD-only O1C-0116 HAMIR identity-residual run."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Mapping, Sequence, cast

import numpy as np

from .full256_forward_assignment import compile_full256_forward_read_plan
from .full256_proof_pool import make_deterministic_known_target
from .living_inverse import PublicTargetView, key_bits
from .o1c114_parent_criticality_local_reader import (
    BUILD_FIELD_SEALS,
    BUILD_INDICES,
    BUILD_SEED,
    BUILD_SPLIT,
    BuildFieldSeal,
    LocalFeaturePanel,
    extract_local_features,
    load_sealed_build_field,
)
from .o1c116_hamir_residual import (
    ALPHA_GRID,
    BASE_L2,
    BASE_STATE_BYTES,
    RESIDUAL_STATE_BYTES,
    InnerOOF,
    OuterPrediction,
    ResidualTarget,
    finish_outer_fold,
    fit_inner_oof,
)
from .o1c116_hamir_response import (
    ANCHOR_COUNT,
    ARM_ORDER,
    BASIS_SHA256,
    CHANNEL_COUNT,
    DEPLOYMENT_STATE_BYTES,
    HAMIR_COMPONENT_BYTES,
    KEY_BITS,
    STATE_BYTES,
    HamirReadout,
    HamirResponse,
    build_hamir_response,
    read_hamir_response,
    required_forward_variables,
)
from .proof_parent_criticality import transform_parent_criticality_field


ATTEMPT_ID = "O1C-0116"
CONFIG_SCHEMA = "o1-256-o1c116-hamir-response-run-config-v1"
RESULT_SCHEMA = "o1-256-o1c116-hamir-response-result-v1"
SLUG = "hamir-response-v1"
ARM_NAMES = (*ARM_ORDER, "key_rotated")
SIDECAR_RELATIVE = tuple(
    Path(
        "runs/20260717_152827_O1C-0018_full256-online-real-gate-dev-v1/"
        f"artifacts/pools/build-{index:04d}.json"
    )
    for index in BUILD_INDICES
)
SIDECAR_SHA256 = (
    "c916798307b514f1dfb517f3edabb1b01f983a5afd2beb1294964bb48a432f79",
    "1e6b1d30ca12dc506cf2b06352cd09d334f0719aa933d0da91bf75f3deeed8c1",
    "644dd2d5a0a9b4db928e50e0baa13e0b5f2c7a34fd7be923c27d8a2b5988f4f9",
    "7e6590c49473bef356a550134f9727beb69aa46808fc9fcdc505ec03e2261029",
)
SEMANTIC_MAP_RELATIVE = Path(
    "runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1/"
    "artifacts/cnf/full256_chacha20.map.json"
)
RESULT_RELATIVE = Path("research/O1C0116_HAMIR_RESPONSE_RESULT_20260721.json")


class O1C116RunError(RuntimeError):
    """The frozen config, label lifecycle, metric, or capsule differs."""


@dataclass(frozen=True)
class LabelFreeTarget:
    """One public target after all response arms have been frozen."""

    seal: BuildFieldSeal
    public: PublicTargetView
    local: LocalFeaturePanel
    response: HamirResponse
    key_rotated_response: HamirResponse
    swapped_response: HamirResponse | None


def lab_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _canonical_bytes(value: object) -> bytes:
    try:
        rendered = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
            ensure_ascii=True,
        )
    except (TypeError, ValueError) as exc:
        raise O1C116RunError("value is not canonical JSON") from exc
    return (rendered + "\n").encode("ascii")


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _json_object(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise O1C116RunError(f"{label} must be an object")
    return cast(Mapping[str, object], value)


def _float_value(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise O1C116RunError(f"{label} must be finite numeric")
    result = float(value)
    if not math.isfinite(result):
        raise O1C116RunError(f"{label} must be finite numeric")
    return result


def _int_value(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise O1C116RunError(f"{label} must be an integer")
    return value


def _bool_value(value: object, label: str) -> bool:
    if not isinstance(value, bool):
        raise O1C116RunError(f"{label} must be Boolean")
    return value


def _read_json(path: Path) -> Mapping[str, object]:
    try:
        return _json_object(json.loads(path.read_text("utf-8")), str(path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise O1C116RunError(f"cannot read JSON: {path}") from exc


def _relative_path(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise O1C116RunError(f"{label} path differs")
    path = (root / value).resolve(strict=True)
    if not path.is_relative_to(root):
        raise O1C116RunError(f"{label} escapes lab root")
    return path


def _write_bytes(path: Path, payload: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    return _sha256(payload)


def _write_json(path: Path, value: object) -> str:
    return _write_bytes(path, _canonical_bytes(value))


def _fsync_dir(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _git_state(root: Path) -> tuple[str, bool]:
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    dirty = bool(
        subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=root,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    )
    return commit, dirty


def _peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def load_config(path: str | Path) -> dict[str, object]:
    """Validate the exact BUILD-only config without opening any label source."""

    root = lab_root().resolve(strict=True)
    config_path = Path(path).resolve(strict=True)
    if not config_path.is_relative_to(root):
        raise O1C116RunError("config escapes lab root")
    config = dict(_read_json(config_path))
    source = _json_object(config.get("source"), "source")
    expected = _json_object(source.get("expected_sha256"), "expected_sha256")
    corpus = _json_object(config.get("corpus"), "corpus")
    mechanism = _json_object(config.get("mechanism"), "mechanism")
    reader = _json_object(config.get("reader"), "reader")
    controls = _json_object(config.get("controls"), "controls")
    baselines = _json_object(config.get("baselines"), "baselines")
    success = _json_object(config.get("success"), "success")
    budgets = _json_object(config.get("budgets"), "budgets")
    output = _json_object(config.get("output"), "output")
    expected_field_seals = [
        {
            "index": seal.index,
            "target_id": seal.target_id,
            "path": str(seal.relative_path),
            "bytes": seal.byte_count,
            "sha256": seal.sha256,
            "factor_count": seal.factor_count,
            "public_view_sha256": seal.public_view_sha256,
        }
        for seal in BUILD_FIELD_SEALS
    ]
    if (
        config.get("schema") != CONFIG_SCHEMA
        or config.get("attempt_id") != ATTEMPT_ID
        or config.get("slug") != SLUG
        or config.get("claim_level") != "BUILD_ONLY_REPRESENTATION"
        or corpus.get("seed") != BUILD_SEED
        or corpus.get("split") != BUILD_SPLIT
        or corpus.get("indices") != list(BUILD_INDICES)
        or corpus.get("fresh_targets") != 0
        or corpus.get("development_targets") != 0
        or corpus.get("sidecars") != [str(path) for path in SIDECAR_RELATIVE]
        or corpus.get("sidecar_sha256") != list(SIDECAR_SHA256)
        or corpus.get("sidecar_bytes") != [7029, 7029, 7029, 7029]
        or corpus.get("field_seals") != expected_field_seals
        or mechanism.get("basis_sha256") != BASIS_SHA256
        or mechanism.get("anchor_count") != ANCHOR_COUNT
        or mechanism.get("channel_count") != CHANNEL_COUNT
        or mechanism.get("carrier_bytes") != STATE_BYTES
        or mechanism.get("hamir_component_bytes") != HAMIR_COMPONENT_BYTES
        or mechanism.get("composed_deployment_bytes") != DEPLOYMENT_STATE_BYTES
        or mechanism.get("branch_swap_sentinel_target") != 0
        or reader.get("base_l2") != BASE_L2
        or reader.get("alpha_minimum") != 0.0
        or reader.get("alpha_maximum") != 2.0
        or reader.get("alpha_points") != len(ALPHA_GRID)
        or reader.get("offset_ridge")
        != "scale2=sum(X*X)/16;standardized-l2=1;no-bias"
        or reader.get("nested_target_loo") is not True
        or controls.get("arms") != list(ARM_NAMES)
        or baselines.get("o1c114_local_mean_nll") != 0.6851812377661513
        or baselines.get("o1c114_local_active_correct") != 294
        or baselines.get("o1c114_local_active_count") != 491
        or baselines.get("o1c114_raw_sign_mean_nll") != 0.6879217269861749
        or baselines.get("o1c114_raw_sign_active_correct") != 273
        or baselines.get("o1c114_raw_sign_active_count") != 491
        or success.get("minimum_identity_nll_improvement") != 0.003
        or success.get("minimum_control_nll_margin") != 0.002
        or success.get("minimum_positive_folds") != 3
        or success.get("minimum_active_correct") != 305
        or success.get("required_active_count") != 491
        or output.get("authoritative_result") != str(RESULT_RELATIVE)
        or budgets.get("maximum_wall_seconds") != 120
        or budgets.get("maximum_peak_rss_bytes") != 1_073_741_824
        or budgets.get("maximum_persistent_artifact_bytes") != 16_777_216
        or budgets.get("maximum_solver_calls") != 0
        or budgets.get("maximum_page_burns") != 0
        or budgets.get("maximum_fresh_targets") != 0
        or budgets.get("maximum_development_label_reads") != 0
        or budgets.get("maximum_sibling_reads") != 0
        or budgets.get("maximum_sibling_writes") != 0
        or budgets.get("maximum_gpu_calls") != 0
        or budgets.get("maximum_mps_calls") != 0
    ):
        raise O1C116RunError("frozen O1C-0116 config differs")

    source_names = (
        "semantic_map",
        "hamir_core",
        "residual_core",
        "runner",
        "o1c114_reader",
        "forward_assignment",
        "parent_criticality",
        "design",
    )
    for name in source_names:
        source_path = _relative_path(root, source.get(name), f"source.{name}")
        digest = expected.get(name)
        if not isinstance(digest, str) or _sha256_file(source_path) != digest:
            raise O1C116RunError(f"source hash differs for {name}")
    if _relative_path(root, source.get("semantic_map"), "semantic_map") != (
        root / SEMANTIC_MAP_RELATIVE
    ).resolve(strict=True):
        raise O1C116RunError("semantic map path differs")
    for relative, digest in zip(SIDECAR_RELATIVE, SIDECAR_SHA256, strict=True):
        sidecar = (root / relative).resolve(strict=True)
        if not sidecar.is_relative_to(root) or _sha256_file(sidecar) != digest:
            raise O1C116RunError("BUILD sidecar seal differs")
    config["_config_path"] = str(config_path)
    config["_config_sha256"] = _sha256_file(config_path)
    return config


def _public_from_sidecar(path: Path, seal: BuildFieldSeal) -> PublicTargetView:
    sidecar = _read_json(path)
    pool = _json_object(sidecar.get("pool"), "sidecar.pool")
    raw = _json_object(pool.get("public_view"), "sidecar.public_view")
    schedule = raw.get("counter_schedule")
    blocks = raw.get("output_blocks_hex")
    nonce_hex = raw.get("nonce_hex")
    if (
        sidecar.get("schema") != "o1-256-fullround-online-real-gate-v1"
        or sidecar.get("split") != BUILD_SPLIT
        or sidecar.get("target_id") != seal.target_id
        or sidecar.get("labels_materialized") != 0
        or sidecar.get("target_key_inputs_to_probe") != 0
        or sidecar.get("target_trace_inputs") != 0
        or pool.get("target_id") != seal.target_id
        or pool.get("target_key_inputs") != 0
        or pool.get("target_trace_inputs") != 0
        or raw.get("schema") != "o1-256-public-target-view-v1"
        or raw.get("target_key_included") is not False
        or raw.get("target_trace_included") is not False
        or raw.get("unknown_key_bits") != 256
        or raw.get("rounds") != 20
        or raw.get("feed_forward") is not True
        or not isinstance(schedule, list)
        or len(schedule) != 1
        or not all(isinstance(value, int) and not isinstance(value, bool) for value in schedule)
        or not isinstance(blocks, list)
        or len(blocks) != 1
        or not all(isinstance(value, str) for value in blocks)
        or not isinstance(nonce_hex, str)
    ):
        raise O1C116RunError("BUILD public sidecar boundary differs")
    try:
        public = PublicTargetView(
            counter_schedule=tuple(schedule),
            nonce=bytes.fromhex(nonce_hex),
            output_blocks=tuple(bytes.fromhex(value) for value in blocks),
            rounds=20,
        )
        public.validate()
    except (ValueError, TypeError) as exc:
        raise O1C116RunError("BUILD public sidecar encoding differs") from exc
    if (
        public.digest() != seal.public_view_sha256
        or sidecar.get("public_view_sha256") != public.digest()
        or pool.get("public_view_sha256") != public.digest()
    ):
        raise O1C116RunError("BUILD public digest differs")
    return public


def _response_array_bytes(array: np.ndarray) -> bytes:
    if (
        array.dtype != np.float64
        or array.shape != (256, CHANNEL_COUNT)
        or not np.all(np.isfinite(array))
    ):
        raise O1C116RunError("response array differs")
    return array.astype("<f8", copy=False).tobytes(order="C")


def _freeze_label_free_targets(
    root: Path,
    run_dir: Path,
    semantic_map: Path,
    *,
    config_sha256: str,
    git_commit: str,
    source_seals: Mapping[str, object],
) -> tuple[tuple[LabelFreeTarget, ...], dict[str, object]]:
    targets: list[LabelFreeTarget] = []
    records: list[dict[str, object]] = []
    branch_swap_record: dict[str, object] | None = None
    for seal, sidecar_relative in zip(
        BUILD_FIELD_SEALS, SIDECAR_RELATIVE, strict=True
    ):
        public = _public_from_sidecar(root / sidecar_relative, seal)
        field = load_sealed_build_field(seal.index, root)
        local = extract_local_features(field)
        plan = compile_full256_forward_read_plan(
            semantic_map, required_forward_variables(field)
        )
        response = build_hamir_response(field, plan, public=public)
        rotated_field = transform_parent_criticality_field(field, rotate="key")
        rotated_plan = compile_full256_forward_read_plan(
            semantic_map, required_forward_variables(rotated_field)
        )
        rotated_response = build_hamir_response(
            rotated_field, rotated_plan, public=public
        )

        swapped_response: HamirResponse | None = None
        if seal.index == 0:
            swapped_response = build_hamir_response(
                field, plan, public=public, branch_order=(1, 0)
            )
            exact = all(
                np.array_equal(swapped_response.arm(arm), -response.arm(arm))
                for arm in ARM_ORDER
            )
            if not exact:
                raise O1C116RunError("branch-swap sentinel is not exactly odd")
            branch_swap_record = {
                "target_index": seal.index,
                "exact_negation": True,
                "factual_aggregate_sha256": response.aggregate_sha256,
                "swapped_aggregate_sha256": swapped_response.aggregate_sha256,
            }

        arm_arrays = {
            "primary": response.primary,
            "identity_erased": response.identity_erased,
            "target_salted": response.target_salted,
            "key_rotated": rotated_response.primary,
        }
        arm_states = {
            "primary": response.state_bytes("primary"),
            "identity_erased": response.state_bytes("identity_erased"),
            "target_salted": response.state_bytes("target_salted"),
            "key_rotated": rotated_response.state_bytes("primary"),
        }
        arm_record: dict[str, object] = {}
        for arm in ARM_NAMES:
            feature_relative = Path("features") / f"{seal.target_id}-{arm}.f64le"
            state_relative = Path("states") / f"{seal.target_id}-{arm}.hamir"
            feature_payload = _response_array_bytes(arm_arrays[arm])
            state_payload = arm_states[arm]
            arm_record[arm] = {
                "feature_path": str(feature_relative),
                "feature_bytes": len(feature_payload),
                "feature_sha256": _write_bytes(run_dir / feature_relative, feature_payload),
                "state_path": str(state_relative),
                "state_bytes": len(state_payload),
                "state_sha256": _write_bytes(run_dir / state_relative, state_payload),
            }
        local_payload = local.normalized.astype("<f8", copy=False).tobytes(order="C")
        active_payload = local.active.astype(np.uint8).tobytes(order="C")
        local_relative = Path("features") / f"{seal.target_id}-o1c114-local.f64le"
        active_relative = Path("features") / f"{seal.target_id}-active.u8"
        coverage_relative = Path("features") / f"{seal.target_id}-coverage.u8"
        record = {
            "target_index": seal.index,
            "target_id": seal.target_id,
            "public_sha256": public.digest(),
            "field_sha256": field.state_sha256,
            "field_factor_count": len(field.factors),
            "forward_semantic_sha256": plan.semantic_sha256,
            "key_rotated_forward_semantic_sha256": rotated_plan.semantic_sha256,
            "active_coordinates": response.active_count,
            "local_feature_path": str(local_relative),
            "local_feature_sha256": _write_bytes(run_dir / local_relative, local_payload),
            "active_path": str(active_relative),
            "active_sha256": _write_bytes(run_dir / active_relative, active_payload),
            "coverage_path": str(coverage_relative),
            "coverage_sha256": _write_bytes(
                run_dir / coverage_relative, response.coverage.tobytes()
            ),
            "response_aggregate_sha256": response.aggregate_sha256,
            "key_rotated_response_aggregate_sha256": rotated_response.aggregate_sha256,
            "arms": arm_record,
        }
        records.append(record)
        targets.append(
            LabelFreeTarget(
                seal=seal,
                public=public,
                local=local,
                response=response,
                key_rotated_response=rotated_response,
                swapped_response=swapped_response,
            )
        )
    if branch_swap_record is None:
        raise O1C116RunError("branch-swap sentinel was not executed")
    freeze = {
        "schema": "o1-256-o1c116-label-free-feature-freeze-v1",
        "attempt_id": ATTEMPT_ID,
        "phase": "ALL_FEATURES_AND_CARRIERS_DURABLE_BEFORE_BUILD_LABELS",
        "config_sha256": config_sha256,
        "git_commit": git_commit,
        "source_expected_sha256": dict(source_seals),
        "basis_sha256": BASIS_SHA256,
        "labels_materialized": 0,
        "development_label_reads": 0,
        "fresh_targets": 0,
        "page_burns": 0,
        "solver_calls": 0,
        "branch_swap_sentinel": branch_swap_record,
        "targets": records,
    }
    _write_json(run_dir / "feature-freeze.json", freeze)
    _fsync_dir(run_dir / "features")
    _fsync_dir(run_dir / "states")
    _fsync_dir(run_dir)
    return tuple(targets), freeze


def _materialize_build_labels(targets: Sequence[LabelFreeTarget]) -> tuple[np.ndarray, ...]:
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
            raise O1C116RunError("late BUILD label seal differs")
        value = key_bits(known._key).astype(np.float64)  # noqa: SLF001
        value.setflags(write=False)
        labels.append(value)
    return tuple(labels)


def _arm_matrix(target: LabelFreeTarget, arm: str) -> np.ndarray:
    if arm == "key_rotated":
        return target.key_rotated_response.primary
    if arm in ARM_ORDER:
        return target.response.arm(arm)
    raise O1C116RunError("HAMIR arm differs")


def _inner_freeze(
    run_dir: Path,
    corpora: Mapping[str, tuple[ResidualTarget, ...]],
) -> tuple[dict[tuple[str, int], InnerOOF], dict[str, object]]:
    frozen: dict[tuple[str, int], InnerOOF] = {}
    arm_records: dict[str, object] = {}
    for arm in ARM_NAMES:
        folds: list[dict[str, object]] = []
        corpus = corpora[arm]
        for held_out in BUILD_INDICES:
            training = tuple(target for target in corpus if target.index != held_out)
            inner = fit_inner_oof(training)
            frozen[(arm, held_out)] = inner
            raw_relative = Path("inner") / f"{arm}-holdout-{held_out}-raw.f64le"
            offset_relative = Path("inner") / f"{arm}-holdout-{held_out}-offset.f64le"
            raw_payload = inner.raw_predictions.astype("<f8", copy=False).tobytes()
            offset_payload = inner.offsets.astype("<f8", copy=False).tobytes()
            folds.append(
                {
                    "held_out_index": held_out,
                    "inner_target_indices": list(inner.target_indices),
                    "inner_training_indices": [list(value) for value in inner.training_indices],
                    "regularizations": list(inner.regularizations),
                    "raw_path": str(raw_relative),
                    "raw_sha256": _write_bytes(run_dir / raw_relative, raw_payload),
                    "offset_path": str(offset_relative),
                    "offset_sha256": _write_bytes(
                        run_dir / offset_relative, offset_payload
                    ),
                }
            )
        arm_records[arm] = folds
    freeze = {
        "schema": "o1-256-o1c116-inner-oof-freeze-v1",
        "attempt_id": ATTEMPT_ID,
        "phase": "ALL_INNER_OOF_PREDICTIONS_DURABLE_BEFORE_ALPHA_SELECTION",
        "alpha_grid": {"minimum": 0.0, "maximum": 2.0, "points": len(ALPHA_GRID)},
        "arms": arm_records,
    }
    _write_json(run_dir / "inner-freeze.json", freeze)
    _fsync_dir(run_dir / "inner")
    _fsync_dir(run_dir)
    return frozen, freeze


def _fold_metrics(
    prediction: OuterPrediction, target: ResidualTarget
) -> dict[str, object]:
    logits = prediction.logits
    base = prediction.base_logits
    labels = target.labels
    active = target.local.active
    losses = np.logaddexp(0.0, logits) - labels * logits
    base_losses = np.logaddexp(0.0, base) - labels * base
    probabilities = 1.0 / (1.0 + np.exp(-np.clip(logits, -35.0, 35.0)))
    hard = logits > 0.0
    base_hard = base > 0.0
    truth = labels.astype(np.bool_)
    active_count = int(np.sum(active))
    active_correct = int(np.sum(hard[active] == truth[active]))
    base_active_correct = int(np.sum(base_hard[active] == truth[active]))
    nll = float(np.mean(losses, dtype=np.float64))
    base_nll = float(np.mean(base_losses, dtype=np.float64))
    return {
        "target_index": target.index,
        "alpha": prediction.alpha,
        "active_count": active_count,
        "active_correct": active_correct,
        "active_accuracy": active_correct / active_count,
        "base_active_correct": base_active_correct,
        "base_active_accuracy": base_active_correct / active_count,
        "deterministic_correct": int(np.sum(hard == truth)),
        "base_deterministic_correct": int(np.sum(base_hard == truth)),
        "nll": nll,
        "base_nll": base_nll,
        "identity_improvement": base_nll - nll,
        "compression_bits": KEY_BITS * (math.log(2.0) - nll) / math.log(2.0),
        "base_compression_bits": KEY_BITS
        * (math.log(2.0) - base_nll)
        / math.log(2.0),
        "active_nll": float(np.mean(losses[active], dtype=np.float64)),
        "brier": float(np.mean(np.square(probabilities - labels), dtype=np.float64)),
        "residual_regularization": prediction.residual_fit.regularization,
        "alpha_bit_evaluations": prediction.alpha_bit_evaluations,
    }


def _finish_predictions(
    run_dir: Path,
    corpora: Mapping[str, tuple[ResidualTarget, ...]],
    inner: Mapping[tuple[str, int], InnerOOF],
) -> tuple[dict[str, object], dict[str, tuple[OuterPrediction, ...]]]:
    summaries: dict[str, object] = {}
    predictions: dict[str, tuple[OuterPrediction, ...]] = {}
    for arm in ARM_NAMES:
        folds: list[dict[str, object]] = []
        arm_predictions: list[OuterPrediction] = []
        corpus = corpora[arm]
        by_index = {target.index: target for target in corpus}
        for held_out in BUILD_INDICES:
            prediction = finish_outer_fold(
                corpus, held_out, inner[(arm, held_out)]
            )
            arm_predictions.append(prediction)
            logit_relative = Path("predictions") / f"{arm}-holdout-{held_out}-logits.f64le"
            base_relative = Path("readouts") / f"{arm}-holdout-{held_out}-base.f64le"
            residual_relative = Path("readouts") / f"{arm}-holdout-{held_out}-residual.f64le"
            metric = _fold_metrics(prediction, by_index[held_out])
            metric.update(
                {
                    "logit_path": str(logit_relative),
                    "logit_sha256": _write_bytes(
                        run_dir / logit_relative,
                        prediction.logits.astype("<f8", copy=False).tobytes(),
                    ),
                    "base_state_path": str(base_relative),
                    "base_state_sha256": _write_bytes(
                        run_dir / base_relative, prediction.base_fit.to_bytes()
                    ),
                    "residual_state_path": str(residual_relative),
                    "residual_state_sha256": _write_bytes(
                        run_dir / residual_relative,
                        prediction.residual_state_bytes(),
                    ),
                }
            )
            folds.append(metric)
        mean_nll = float(
            np.mean(
                [_float_value(fold["nll"], "fold.nll") for fold in folds]
            )
        )
        mean_base_nll = float(
            np.mean(
                [
                    _float_value(fold["base_nll"], "fold.base_nll")
                    for fold in folds
                ]
            )
        )
        summaries[arm] = {
            "folds": folds,
            "mean_nll": mean_nll,
            "mean_base_nll": mean_base_nll,
            "identity_improvement": mean_base_nll - mean_nll,
            "active_count": sum(
                _int_value(fold["active_count"], "fold.active_count")
                for fold in folds
            ),
            "active_correct": sum(
                _int_value(fold["active_correct"], "fold.active_correct")
                for fold in folds
            ),
            "active_accuracy": sum(
                _int_value(fold["active_correct"], "fold.active_correct")
                for fold in folds
            )
            / sum(
                _int_value(fold["active_count"], "fold.active_count")
                for fold in folds
            ),
            "compression_bits": KEY_BITS
            * len(folds)
            * (math.log(2.0) - mean_nll)
            / math.log(2.0),
            "base_compression_bits": KEY_BITS
            * len(folds)
            * (math.log(2.0) - mean_base_nll)
            / math.log(2.0),
            "deterministic_correct": sum(
                _int_value(
                    fold["deterministic_correct"], "fold.deterministic_correct"
                )
                for fold in folds
            ),
            "mean_brier": float(
                np.mean(
                    [
                        _float_value(fold["brier"], "fold.brier")
                        for fold in folds
                    ]
                )
            ),
            "alphas": [
                _float_value(fold["alpha"], "fold.alpha") for fold in folds
            ],
        }
        predictions[arm] = tuple(arm_predictions)
    _fsync_dir(run_dir / "predictions")
    _fsync_dir(run_dir / "readouts")
    _fsync_dir(run_dir)
    return summaries, predictions


def _decision(arms: Mapping[str, object], config: Mapping[str, object]) -> dict[str, object]:
    success = _json_object(config.get("success"), "success")
    primary = _json_object(arms.get("primary"), "primary")
    primary_folds = cast(list[Mapping[str, object]], primary.get("folds"))
    identity_improvement = _float_value(
        primary["identity_improvement"], "primary.identity_improvement"
    )
    identity_positive_folds = sum(
        _float_value(
            fold["identity_improvement"], "fold.identity_improvement"
        )
        > 0.0
        for fold in primary_folds
    )
    control_margins: dict[str, float] = {}
    control_positive_folds: dict[str, int] = {}
    for name in ("identity_erased", "target_salted", "key_rotated"):
        control = _json_object(arms.get(name), name)
        control_folds = cast(list[Mapping[str, object]], control.get("folds"))
        control_margins[name] = _float_value(
            control["mean_nll"], f"{name}.mean_nll"
        ) - _float_value(
            primary["mean_nll"], "primary.mean_nll"
        )
        control_positive_folds[name] = sum(
            _float_value(control_fold["nll"], "control_fold.nll")
            - _float_value(primary_fold["nll"], "primary_fold.nll")
            > 0.0
            for primary_fold, control_fold in zip(
                primary_folds, control_folds, strict=True
            )
        )
    checks = {
        "identity_nll_improvement": identity_improvement
        >= _float_value(
            success["minimum_identity_nll_improvement"],
            "minimum_identity_nll_improvement",
        ),
        "identity_positive_folds": identity_positive_folds
        >= _int_value(success["minimum_positive_folds"], "minimum_positive_folds"),
        "active_correct": _int_value(
            primary["active_correct"], "primary.active_correct"
        )
        >= _int_value(success["minimum_active_correct"], "minimum_active_correct"),
        "active_count_exact": _int_value(
            primary["active_count"], "primary.active_count"
        )
        == _int_value(success["required_active_count"], "required_active_count"),
        "all_control_nll_margins": all(
            margin
            >= _float_value(
                success["minimum_control_nll_margin"],
                "minimum_control_nll_margin",
            )
            for margin in control_margins.values()
        ),
        "all_control_positive_folds": all(
            count
            >= _int_value(
                success["minimum_positive_folds"], "minimum_positive_folds"
            )
            for count in control_positive_folds.values()
        ),
    }
    passed = all(checks.values())
    erased = _json_object(arms.get("identity_erased"), "identity_erased")
    erased_folds = cast(list[Mapping[str, object]], erased.get("folds"))
    erased_positive_folds = sum(
        _float_value(fold["identity_improvement"], "erased.identity_improvement")
        > 0.0
        for fold in erased_folds
    )
    erased_response_passed = bool(
        _float_value(
            erased["identity_improvement"], "identity_erased.identity_improvement"
        )
        >= _float_value(
            success["minimum_identity_nll_improvement"],
            "minimum_identity_nll_improvement",
        )
        and erased_positive_folds
        >= _int_value(success["minimum_positive_folds"], "minimum_positive_folds")
        and _int_value(erased["active_correct"], "identity_erased.active_correct")
        >= _int_value(success["minimum_active_correct"], "minimum_active_correct")
        and _int_value(erased["active_count"], "identity_erased.active_count")
        == _int_value(success["required_active_count"], "required_active_count")
    )
    classification = (
        "PASS"
        if passed
        else "RESPONSE_WITHOUT_IDENTITY"
        if erased_response_passed
        else "NO_TRANSFER"
    )
    return {
        "passed": passed,
        "classification": classification,
        "checks": checks,
        "identity_improvement": identity_improvement,
        "identity_positive_folds": identity_positive_folds,
        "control_nll_margins": control_margins,
        "control_positive_folds": control_positive_folds,
        "identity_erased_response_passed": erased_response_passed,
        "identity_erased_positive_folds": erased_positive_folds,
        "next_action": (
            "Freeze this exact composed operator for one sealed target and feed its proposals to the O1C-0113 verifier."
            if passed
            else "Close retained-H16 HAMIR without a resweep; preserve O1C-0114 and regenerate raw chronological RUP events before Counter aggregation."
        ),
    }


def _manifest(run_dir: Path) -> tuple[bytes, int]:
    lines: list[str] = []
    total = 0
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file() or path.name == "artifacts.sha256":
            continue
        relative = path.relative_to(run_dir)
        total += path.stat().st_size
        lines.append(f"{_sha256_file(path)}  {relative}\n")
    return "".join(lines).encode("ascii"), total


def run(config_path: str | Path) -> Path:
    """Execute exactly one formal BUILD-only O1C-0116 run."""

    root = lab_root().resolve(strict=True)
    config = load_config(config_path)
    commit, dirty = _git_state(root)
    if dirty:
        raise O1C116RunError("source freeze must be committed and clean")
    started = datetime.now(UTC)
    start_wall = time.perf_counter()
    start_cpu = time.process_time()
    stamp = started.strftime("%Y%m%d_%H%M%S_%f")
    run_dir = root / "runs" / f"{stamp}_{ATTEMPT_ID}_{SLUG}"
    run_dir.mkdir(parents=False, exist_ok=False)
    _fsync_dir(run_dir.parent)
    try:
        public_config = {
            key: value for key, value in config.items() if not key.startswith("_")
        }
        _write_json(run_dir / "config.json", public_config)
        _fsync_dir(run_dir)
        source = _json_object(config.get("source"), "source")
        source_seals = _json_object(
            source.get("expected_sha256"), "source.expected_sha256"
        )
        semantic_map = (root / SEMANTIC_MAP_RELATIVE).resolve(strict=True)
        targets, feature_freeze = _freeze_label_free_targets(
            root,
            run_dir,
            semantic_map,
            config_sha256=cast(str, config["_config_sha256"]),
            git_commit=commit,
            source_seals=source_seals,
        )
        feature_freeze_sha256 = _sha256_file(run_dir / "feature-freeze.json")

        # The first target-key access in this function occurs only after the
        # complete label-free feature/carrier freeze is durable on disk.
        labels = _materialize_build_labels(targets)
        corpora = {
            arm: tuple(
                ResidualTarget(
                    index=target.seal.index,
                    local=target.local,
                    response=_arm_matrix(target, arm),
                    labels=labels[position],
                )
                for position, target in enumerate(targets)
            )
            for arm in ARM_NAMES
        }
        inner, inner_freeze = _inner_freeze(run_dir, corpora)
        inner_freeze_sha256 = _sha256_file(run_dir / "inner-freeze.json")
        arms, predictions = _finish_predictions(run_dir, corpora, inner)
        decision = _decision(arms, config)
        sentinel = targets[0]
        if sentinel.swapped_response is None:
            raise O1C116RunError("post-fit branch-swap sentinel is missing")
        sentinel_prediction = predictions["primary"][0]
        sentinel_readout = HamirReadout(sentinel_prediction.effective_weights)
        factual_residual = read_hamir_response(
            sentinel.response.primary, sentinel_readout
        )
        swapped_residual = read_hamir_response(
            sentinel.swapped_response.primary, sentinel_readout
        )
        swap_error = float(
            np.max(np.abs(factual_residual + swapped_residual))
        )
        branch_swap_readout = {
            "target_index": 0,
            "holdout_fold": 0,
            "alpha": sentinel_prediction.alpha,
            "effective_readout_sha256": sentinel_readout.sha256,
            "maximum_negation_error": swap_error,
            "tolerance": 2e-14,
            "passed": swap_error <= 2e-14,
        }
        if not branch_swap_readout["passed"]:
            raise O1C116RunError("post-fit branch-swap readout is not odd")

        wall_seconds = time.perf_counter() - start_wall
        cpu_seconds = time.process_time() - start_cpu
        budgets = _json_object(config.get("budgets"), "budgets")
        resource_record = {
            "wall_seconds": wall_seconds,
            "cpu_seconds": cpu_seconds,
            "peak_rss_bytes": _peak_rss_bytes(),
            "candidate_forward_evaluations": 9 * ANCHOR_COUNT * 256 * 2,
            "solver_calls": 0,
            "page_burns": 0,
            "fresh_targets": 0,
            "development_label_reads": 0,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "gpu_calls": 0,
            "mps_calls": 0,
        }
        resource_record["compliant"] = bool(
            wall_seconds
            <= _int_value(budgets["maximum_wall_seconds"], "maximum_wall_seconds")
            and _int_value(
                resource_record["peak_rss_bytes"], "resource.peak_rss_bytes"
            )
            <= _int_value(
                budgets["maximum_peak_rss_bytes"], "maximum_peak_rss_bytes"
            )
        )
        completed = datetime.now(UTC)
        mechanism_classification = decision.get("classification")
        if mechanism_classification not in (
            "PASS",
            "RESPONSE_WITHOUT_IDENTITY",
            "NO_TRANSFER",
        ):
            raise O1C116RunError("mechanism classification differs")
        classification = (
            cast(str, mechanism_classification)
            if _bool_value(resource_record["compliant"], "resource.compliant")
            else "RESOURCE"
        )
        scientific_classification = {
            "PASS": "BUILD_POSITIVE_IDENTITY_RESIDUAL",
            "RESPONSE_WITHOUT_IDENTITY": "BUILD_RESPONSE_WITHOUT_IDENTITY",
            "NO_TRANSFER": "BUILD_NULL_IDENTITY_PRESERVED",
            "RESOURCE": "RESOURCE",
        }[classification]
        if classification == "RESOURCE":
            decision["passed"] = False
            decision["classification"] = "RESOURCE"
            decision["next_action"] = (
                "Repeat unchanged only after restoring the frozen resource envelope."
            )
        baselines = dict(_json_object(config.get("baselines"), "baselines"))
        result = {
            "schema": RESULT_SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "classification": classification,
            "scientific_classification": scientific_classification,
            "started_utc": started.isoformat(),
            "completed_utc": completed.isoformat(),
            "git_commit": commit,
            "config_sha256": config["_config_sha256"],
            "basis_sha256": BASIS_SHA256,
            "claim_boundary": {
                "build_only": True,
                "attacker_valid_key_recovery": False,
                "attacker_valid_recovered_bits": 0,
                "development_or_fresh_labels_read": False,
                "page23_unburned": True,
                "solver_calls": 0,
            },
            "state": {
                "label_free_carrier_bytes": STATE_BYTES,
                "residual_readout_bytes": RESIDUAL_STATE_BYTES,
                "o1c114_backbone_bytes": BASE_STATE_BYTES,
                "hamir_component_bytes": HAMIR_COMPONENT_BYTES,
                "composed_deployment_bytes": DEPLOYMENT_STATE_BYTES,
                "stream_length_dependent": False,
            },
            "feature_freeze_sha256": feature_freeze_sha256,
            "inner_freeze_sha256": inner_freeze_sha256,
            "feature_freeze": feature_freeze,
            "inner_freeze": inner_freeze,
            "baselines": baselines,
            "arms": arms,
            "decision": decision,
            "branch_swap_readout": branch_swap_readout,
            "resource": resource_record,
        }
        _write_json(run_dir / "result.json", result)
        _write_json(run_dir / "resource.json", resource_record)
        command = (
            "PYTHONPATH=src .venv/bin/python -m "
            "o1_crypto_lab.o1c116_hamir_response_run --config "
            f"{Path(config_path)}\n"
        ).encode("utf-8")
        _write_bytes(run_dir / "command.txt", command)
        primary_summary = _json_object(arms["primary"], "primary summary")
        run_markdown = (
            f"# {ATTEMPT_ID}\n\n"
            f"Classification: `{classification}`\n\n"
            "Primary mean NLL: "
            f"`{_float_value(primary_summary['mean_nll'], 'primary.mean_nll'):.12f}`.\n\n"
            "Identity mean NLL: "
            f"`{_float_value(primary_summary['mean_base_nll'], 'primary.mean_base_nll'):.12f}`.\n\n"
            "Page 23 remained unburned; no DEVELOPMENT or fresh label was read.\n"
        ).encode("utf-8")
        _write_bytes(run_dir / "RUN.md", run_markdown)
        manifest, artifact_bytes = _manifest(run_dir)
        if artifact_bytes > _int_value(
            budgets["maximum_persistent_artifact_bytes"],
            "maximum_persistent_artifact_bytes",
        ):
            raise O1C116RunError("persistent artifact budget exceeded")
        _write_bytes(run_dir / "artifacts.sha256", manifest)
        _fsync_dir(run_dir)

        result_path = root / RESULT_RELATIVE
        temporary = result_path.with_suffix(result_path.suffix + ".tmp")
        _write_bytes(temporary, _canonical_bytes(result))
        try:
            os.link(temporary, result_path)
        except FileExistsError as exc:
            raise O1C116RunError(
                "canonical research result already exists"
            ) from exc
        temporary.unlink()
        _fsync_dir(result_path.parent)
        return run_dir
    except Exception:
        (run_dir / "INCOMPLETE").write_text(
            "Formal run aborted after run directory creation. Inspect durable phase files.\n",
            encoding="utf-8",
        )
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    run_dir = run(args.config)
    print(run_dir)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = [
    "ARM_NAMES",
    "ATTEMPT_ID",
    "CONFIG_SCHEMA",
    "LabelFreeTarget",
    "O1C116RunError",
    "RESULT_SCHEMA",
    "SIDECAR_RELATIVE",
    "SIDECAR_SHA256",
    "lab_root",
    "load_config",
    "main",
    "run",
]
