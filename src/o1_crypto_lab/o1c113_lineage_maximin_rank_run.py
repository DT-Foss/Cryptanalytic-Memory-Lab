"""Execute the frozen O1C-0113 retrospective full-key rank diagnostic."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import stat
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence, cast

import numpy as np

from .causal_attic_v1 import canonical_json_bytes
from .chacha_trace import chacha20_blocks
from .full256_broker import public_view_from_publication, verify_reveal
from .living_inverse import PublicTargetView
from .o1c113_lineage_maximin_rank import (
    ATTEMPT_ID,
    BLOCK_COUNT,
    BLOCK_ROTATED_CONTROL,
    CONTROLS,
    DECOY_COUNT,
    KEY_ROTATED_CONTROL,
    PREFIXES,
    PRIMARY_CONTROL,
    Registry,
    build_forward_runtime,
    descending_midranks,
    evaluate_candidate_assignments,
    load_page23_registry,
    prefix_rank_poe,
    required_forward_variables,
    score_assignments,
    score_truth_against_decoys,
)


CONFIG_SCHEMA = "o1-256-o1c113-lineage-maximin-rank-config-v1"
FREEZE_SCHEMA = "o1-256-o1c113-lineage-maximin-score-freeze-v1"
RESULT_SCHEMA = "o1-256-o1c113-lineage-maximin-rank-result-v1"
RESOURCE_SCHEMA = "o1-256-o1c113-lineage-maximin-resource-v1"
DEFAULT_CONFIG_RELATIVE = Path("configs/o1c113_lineage_maximin_rank_v1.json")
DEFAULT_RESULT_RELATIVE = Path(
    "research/O1C0113_LINEAGE_MAXIMIN_RANK_RESULT_20260721.json"
)
CAPSULE_SLUG = "O1C-0113_lineage-maximin-rank-v1"

STRONG_CLASSIFICATION = "RETROSPECTIVE_LINEAGE_MAXIMIN_STRONG_SIGNAL"
BREADCRUMB_CLASSIFICATION = (
    "RETROSPECTIVE_LINEAGE_MAXIMIN_RANK_BREADCRUMB"
)
NULL_CLASSIFICATION = "RETROSPECTIVE_LINEAGE_MAXIMIN_NO_ALIGNMENT"
CONTAMINATED_CLASSIFICATION = "CONTAMINATED_DUPLICATE_TRUTH"
RESOURCE_CLASSIFICATION = "O1C113_RESOURCE_CEILING_EXCEEDED"


class O1C113RunError(RuntimeError):
    """A frozen source, input, lifecycle boundary, or output differs."""


def lab_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _mapping(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise O1C113RunError(f"{label} differs")
    return cast(Mapping[str, object], value)


def _sequence(value: object, label: str) -> Sequence[object]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise O1C113RunError(f"{label} differs")
    return cast(Sequence[object], value)


def _positive_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise O1C113RunError(f"{label} differs")
    return value


def _nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise O1C113RunError(f"{label} differs")
    return value


def _digest(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise O1C113RunError(f"{label} differs")
    return value


def _relative_path(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value or Path(value).is_absolute():
        raise O1C113RunError(f"{label} differs")
    path = root / value
    try:
        path.resolve().relative_to(root)
    except (OSError, ValueError) as exc:
        raise O1C113RunError(f"{label} escapes the lab root") from exc
    return path


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as exc:
        raise O1C113RunError(f"{label} is unreadable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise O1C113RunError(f"{label} is not a regular file")
    return payload


def _sealed_row(row_value: object, label: str) -> tuple[str, int, str]:
    row = _mapping(row_value, label)
    if set(row) != {"path", "serialized_bytes", "sha256"}:
        raise O1C113RunError(f"{label} row differs")
    path = row.get("path")
    if not isinstance(path, str) or not path:
        raise O1C113RunError(f"{label} path differs")
    return (
        path,
        _positive_integer(row.get("serialized_bytes"), f"{label} bytes"),
        _digest(row.get("sha256"), f"{label} SHA-256"),
    )


def _read_sealed(root: Path, row_value: object, label: str) -> tuple[Path, bytes]:
    relative, expected_bytes, expected_sha256 = _sealed_row(row_value, label)
    path = _relative_path(root, relative, label)
    payload = _read_regular(path, label)
    if len(payload) != expected_bytes or _sha256(payload) != expected_sha256:
        raise O1C113RunError(f"{label} seal differs")
    return path, payload


def _future_sealed_path(
    root: Path, row_value: object, label: str
) -> tuple[Path, int, str]:
    """Validate a truth-bearing row without touching its filesystem target."""

    relative, expected_bytes, expected_sha256 = _sealed_row(row_value, label)
    return (
        _relative_path(root, relative, label),
        expected_bytes,
        expected_sha256,
    )


def _json(payload: bytes, label: str, *, canonical: bool = False) -> Mapping[str, object]:
    try:
        value = json.loads(payload)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise O1C113RunError(f"{label} JSON differs") from exc
    row = _mapping(value, label)
    if canonical and canonical_json_bytes(dict(row)) != payload:
        raise O1C113RunError(f"{label} canonical JSON differs")
    return row


def _atomic_new(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    if path.exists() or temporary.exists():
        raise O1C113RunError(f"refusing to overwrite {path}")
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


def _write_capsule(path: Path, payload: bytes) -> dict[str, object]:
    _atomic_new(path, payload)
    return {
        "path": path.name if path.parent.name != "scores" else f"scores/{path.name}",
        "serialized_bytes": len(payload),
        "sha256": _sha256(payload),
    }


def _f64_payload(values: np.ndarray) -> bytes:
    array = np.asarray(values, dtype=np.float64)
    if not np.all(np.isfinite(array)):
        raise O1C113RunError("non-finite float artifact")
    return np.ascontiguousarray(array, dtype="<f8").tobytes(order="C")


def _u64_payload(values: np.ndarray) -> bytes:
    array = np.asarray(values)
    if array.dtype != np.dtype(np.uint64):
        raise O1C113RunError("packed assignment dtype differs")
    return np.ascontiguousarray(array, dtype="<u8").tobytes(order="C")


def _candidate_keys(payload: bytes) -> tuple[bytes, ...]:
    if len(payload) != DECOY_COUNT * 32:
        raise O1C113RunError("candidate-key panel size differs")
    keys = tuple(
        payload[offset : offset + 32] for offset in range(0, len(payload), 32)
    )
    if len(keys) != DECOY_COUNT or len(set(keys)) != DECOY_COUNT:
        raise O1C113RunError("candidate-key panel uniqueness differs")
    return keys


def _union_scope(registry: Registry) -> tuple[int, ...]:
    return tuple(
        sorted(
            {
                variable
                for control in CONTROLS
                for variable in required_forward_variables(registry, control)
            }
        )
    )


def _rank_correlation(left: np.ndarray, right: np.ndarray) -> float:
    first = descending_midranks(np.asarray(left, dtype=np.float64))
    second = descending_midranks(np.asarray(right, dtype=np.float64))
    correlation = float(np.corrcoef(first, second)[0, 1])
    if not math.isfinite(correlation):
        raise O1C113RunError("rank correlation differs")
    return correlation


def _classification(
    ranks: Mapping[str, Mapping[int, int]],
    *,
    strong_maximum: int = 40,
    breadcrumb_maximum: int = 1_024,
) -> tuple[str, dict[str, object]]:
    primary = ranks[PRIMARY_CONTROL]
    full = primary[PREFIXES[-1]]
    first = primary[PREFIXES[0]]
    control_full = {
        control: ranks[control][PREFIXES[-1]]
        for control in (KEY_ROTATED_CONTROL, BLOCK_ROTATED_CONTROL)
    }
    strong = (
        full <= strong_maximum
        and all(rank > strong_maximum for rank in control_full.values())
        and full < first
    )
    breadcrumb = (
        not strong
        and full <= breadcrumb_maximum
        and all(rank > breadcrumb_maximum for rank in control_full.values())
    )
    selected = (
        STRONG_CLASSIFICATION
        if strong
        else BREADCRUMB_CLASSIFICATION
        if breadcrumb
        else NULL_CLASSIFICATION
    )
    return selected, {
        "strong": {
            "passed": strong,
            "primary_full_rank_at_most_40": full <= strong_maximum,
            "both_controls_outside_top_40": all(
                rank > strong_maximum for rank in control_full.values()
            ),
            "prefix_23_improves_on_prefix_1": full < first,
        },
        "breadcrumb": {
            "passed": breadcrumb,
            "primary_full_rank_at_most_1024": full <= breadcrumb_maximum,
            "both_controls_outside_top_1024": all(
                rank > breadcrumb_maximum for rank in control_full.values()
            ),
            "requires_strong_failure": not strong,
        },
        "selected_classification": selected,
    }


def _git_commit(root: Path) -> str:
    process = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=root,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    value = process.stdout.strip()
    if len(value) != 40:
        raise O1C113RunError("git commit identity differs")
    return value


def _validate_config(root: Path, config_path: Path) -> tuple[Mapping[str, object], bytes]:
    payload = _read_regular(config_path, "O1C113 config")
    config = _json(payload, "O1C113 config", canonical=True)
    if (
        config.get("schema") != CONFIG_SCHEMA
        or config.get("attempt_id") != ATTEMPT_ID
        or config.get("claim_level") != "RETROSPECTIVE_FULL_KEY_RANK_DIAGNOSTIC"
    ):
        raise O1C113RunError("O1C113 config identity differs")

    source = _mapping(config.get("source"), "source")
    if set(source) != {"core", "runner", "design", "core_tests", "runner_tests"}:
        raise O1C113RunError("source inventory differs")
    for name, row in source.items():
        _read_sealed(root, row, f"source {name}")

    inputs = _mapping(config.get("inputs"), "inputs")
    required_inputs = {
        "bundle_manifest",
        "resolution_receipt",
        "publication",
        "candidate_keys",
        "o1c57_prefix8",
        "semantic_map",
        "historical_reveal",
    }
    if set(inputs) != required_inputs:
        raise O1C113RunError("input inventory differs")
    for name in sorted(required_inputs - {"historical_reveal"}):
        _read_sealed(root, inputs[name], f"input {name}")
    _future_sealed_path(root, inputs["historical_reveal"], "historical reveal")

    reader = _mapping(config.get("reader"), "reader")
    if (
        tuple(_sequence(reader.get("arms"), "reader arms")) != CONTROLS
        or tuple(_sequence(reader.get("prefixes"), "reader prefixes")) != PREFIXES
        or reader.get("candidate_count") != DECOY_COUNT
        or reader.get("lineage_count") != 23
        or reader.get("joint_population_count") != DECOY_COUNT + 1
        or reader.get("primary_direction") != "higher-lineage-lower-rank-product"
    ):
        raise O1C113RunError("reader contract differs")
    scope = _mapping(reader.get("scope"), "reader scope")
    if (
        scope.get("observed_key_variables") != 255
        or scope.get("observed_internal_variables") != 2726
        or scope.get("observed_public_variables") != 0
    ):
        raise O1C113RunError("reader scope differs")

    gates = _mapping(config.get("gates"), "gates")
    strong = _mapping(gates.get("strong"), "strong gate")
    breadcrumb = _mapping(gates.get("breadcrumb"), "breadcrumb gate")
    if (
        strong.get("maximum_primary_rank") != 40
        or breadcrumb.get("maximum_primary_rank") != 1024
        or gates.get("otherwise_classification") != NULL_CLASSIFICATION
    ):
        raise O1C113RunError("classification gates differ")

    budgets = _mapping(config.get("budgets"), "budgets")
    expected_zero = (
        "maximum_fresh_targets",
        "maximum_fresh_reveal_calls",
        "maximum_native_solver_calls",
        "maximum_science_solver_calls",
        "maximum_page_burns",
        "maximum_gpu_calls",
        "maximum_mps_calls",
        "maximum_refits",
    )
    if any(_nonnegative_integer(budgets.get(name), name) != 0 for name in expected_zero):
        raise O1C113RunError("zero-work budget differs")
    if budgets.get("maximum_historical_reveal_file_reads_during_run") != 1:
        raise O1C113RunError("historical reveal budget differs")
    _positive_integer(budgets.get("maximum_peak_rss_bytes"), "RSS budget")
    _positive_integer(budgets.get("maximum_wall_seconds"), "wall budget")

    audit = _mapping(config.get("lifecycle_audit"), "lifecycle audit")
    if (
        audit.get("known_pre_freeze_metadata_only_reveal_file_accesses") != 1
        or audit.get("known_pre_freeze_truth_key_material_exposures") != 0
        or audit.get("reader_formula_frozen_before_metadata_access") is not True
    ):
        raise O1C113RunError("lifecycle audit differs")

    outputs = _mapping(config.get("outputs"), "outputs")
    authoritative = _mapping(outputs.get("authoritative_result"), "output result")
    if set(authoritative) != {"path"}:
        raise O1C113RunError("authoritative result row differs")
    _relative_path(root, authoritative.get("path"), "authoritative result")
    return config, payload


def _public_inputs(
    root: Path, config: Mapping[str, object]
) -> tuple[PublicTargetView, tuple[bytes, ...], np.ndarray, Path, dict[str, str]]:
    inputs = _mapping(config["inputs"], "inputs")
    publication_path, publication_payload = _read_sealed(
        root, inputs["publication"], "publication"
    )
    candidate_path, candidate_payload = _read_sealed(
        root, inputs["candidate_keys"], "candidate keys"
    )
    prefix_path, prefix_payload = _read_sealed(
        root, inputs["o1c57_prefix8"], "O1C57 prefix-8 scores"
    )
    semantic_path, _ = _read_sealed(root, inputs["semantic_map"], "semantic map")
    try:
        publication = _json(publication_payload, "publication")
        public = public_view_from_publication(publication)
    except ValueError as exc:
        raise O1C113RunError("publication verification differs") from exc
    if public.block_count != BLOCK_COUNT:
        raise O1C113RunError("public block count differs")
    prefix8 = np.frombuffer(prefix_payload, dtype="<f8").copy()
    if prefix8.shape != (DECOY_COUNT,) or not np.all(np.isfinite(prefix8)):
        raise O1C113RunError("O1C57 prefix-8 vector differs")
    return (
        public,
        _candidate_keys(candidate_payload),
        prefix8,
        semantic_path,
        {
            "publication": _sha256(publication_payload),
            "candidate_keys": _sha256(candidate_payload),
            "o1c57_prefix8": _sha256(prefix_payload),
            "semantic_map": _sha256(_read_regular(semantic_path, "semantic map")),
            "publication_path": str(publication_path.relative_to(root)),
            "candidate_path": str(candidate_path.relative_to(root)),
            "prefix8_path": str(prefix_path.relative_to(root)),
        },
    )


def _manifest(capsule: Path) -> bytes:
    lines: list[str] = []
    for path in sorted(item for item in capsule.rglob("*") if item.is_file()):
        if path.name == "artifacts.sha256":
            continue
        payload = _read_regular(path, f"capsule artifact {path.name}")
        lines.append(f"{_sha256(payload)}  {path.relative_to(capsule)}\n")
    return "".join(lines).encode("ascii")


def run_o1c113(
    config_path: str | Path = DEFAULT_CONFIG_RELATIVE,
    *,
    root: Path | None = None,
    timestamp: str | None = None,
) -> Path:
    """Run O1C-0113 once and return its immutable capsule path."""

    base = (root or lab_root()).resolve(strict=True)
    requested = Path(config_path)
    resolved_config = requested if requested.is_absolute() else base / requested
    config, config_payload = _validate_config(base, resolved_config)
    config_sha256 = _sha256(config_payload)
    started_utc = datetime.now(timezone.utc)
    capsule_stamp = timestamp or datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    capsule = base / "runs" / f"{capsule_stamp}_{CAPSULE_SLUG}"
    try:
        capsule.mkdir(parents=True, exist_ok=False)
        (capsule / "scores").mkdir()
    except OSError as exc:
        raise O1C113RunError("capsule creation failed") from exc
    wall_start = time.perf_counter()
    cpu_start = time.process_time()

    public, decoy_keys, old_prefix8, semantic_path, input_hashes = _public_inputs(
        base, config
    )
    registry = load_page23_registry(base)
    scope = _union_scope(registry)
    runtime = build_forward_runtime(semantic_path, scope)
    forward_started = time.perf_counter()
    packed = evaluate_candidate_assignments(runtime, decoy_keys, public)
    forward_seconds = time.perf_counter() - forward_started
    if packed.candidate_count != DECOY_COUNT or packed.variables != scope:
        raise O1C113RunError("packed decoy assignment differs")

    artifact_rows: dict[str, object] = {}
    packed_payload = _u64_payload(packed.words)
    artifact_rows["packed_assignments"] = _write_capsule(
        capsule / "scores/decoy-assignments.u64le", packed_payload
    )
    raw_scores: dict[str, np.ndarray] = {}
    decoy_prefixes: dict[str, dict[int, np.ndarray]] = {}
    scoring_started = time.perf_counter()
    for control in CONTROLS:
        scores = score_assignments(packed, registry, control)
        if scores.shape != (23, DECOY_COUNT):
            raise O1C113RunError("raw lineage score shape differs")
        raw_scores[control] = scores
        raw_name = f"lineage-{control}.f64le"
        artifact_rows[f"raw_{control}"] = _write_capsule(
            capsule / "scores" / raw_name, _f64_payload(scores)
        )
        ranks = descending_midranks(scores)
        prefix_values = prefix_rank_poe(ranks, PREFIXES)
        decoy_prefixes[control] = prefix_values
        for prefix, values in prefix_values.items():
            artifact_rows[f"prefix_{prefix:02d}_{control}"] = _write_capsule(
                capsule / "scores" / f"prefix-{prefix:02d}-{control}.f64le",
                _f64_payload(values),
            )
    scoring_seconds = time.perf_counter() - scoring_started

    primary_full = decoy_prefixes[PRIMARY_CONTROL][PREFIXES[-1]]
    orthogonality = _rank_correlation(old_prefix8, -primary_full)
    freeze = {
        "schema": FREEZE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "claim_level": config["claim_level"],
        "config_sha256": config_sha256,
        "git_commit": _git_commit(base),
        "public_view_sha256": public.digest(),
        "authenticated_input_sha256": input_hashes,
        "registry": {
            **registry.census.describe(),
            "receipt_sha256": registry.receipt_sha256,
            "inventory_sha256": registry.inventory_sha256,
        },
        "assignment": {
            "candidate_count": packed.candidate_count,
            "union_variable_count": len(scope),
            "packed_word_count_per_candidate": packed.words.shape[1],
            "packed_sha256": _sha256(packed_payload),
        },
        "reader": config["reader"],
        "gates": config["gates"],
        "artifacts": artifact_rows,
        "decoy_non_degeneracy": {
            control: {
                "full_prefix_unique_count": int(
                    np.unique(decoy_prefixes[control][PREFIXES[-1]]).size
                ),
                "full_prefix_std": float(
                    np.std(decoy_prefixes[control][PREFIXES[-1]], dtype=np.float64)
                ),
            }
            for control in CONTROLS
        },
        "o1c57_prefix8_rank_correlation": orthogonality,
        "truth_lifecycle": {
            **dict(_mapping(config["lifecycle_audit"], "lifecycle audit")),
            "historical_reveal_file_reads_during_run_before_freeze": 0,
            "truth_key_material_exposures_during_run_before_freeze": 0,
            "score_and_control_state_frozen": True,
        },
        "timing_seconds": {
            "decoy_forward": forward_seconds,
            "decoy_scoring": scoring_seconds,
        },
    }
    freeze_payload = canonical_json_bytes(freeze)
    freeze_sha256 = _sha256(freeze_payload)
    _write_capsule(capsule / "score_freeze.json", freeze_payload)

    # Truth boundary: this is the sole reveal-file read performed by this run.
    inputs = _mapping(config["inputs"], "inputs")
    reveal_path, reveal_expected_bytes, reveal_expected_sha256 = _future_sealed_path(
        base, inputs["historical_reveal"], "historical reveal"
    )
    reveal_payload = _read_regular(reveal_path, "historical reveal")
    if (
        len(reveal_payload) != reveal_expected_bytes
        or _sha256(reveal_payload) != reveal_expected_sha256
    ):
        raise O1C113RunError("historical reveal seal differs")
    try:
        reveal = verify_reveal(_json(reveal_payload, "historical reveal"))
        preimage = _mapping(reveal["commitment_preimage"], "commitment preimage")
        truth_key = bytes.fromhex(str(preimage["key_hex"]))
    except (ValueError, KeyError) as exc:
        raise O1C113RunError("historical reveal verification differs") from exc
    if len(truth_key) != 32:
        raise O1C113RunError("historical truth key length differs")
    truth_collision = truth_key in set(decoy_keys)
    reproduced = chacha20_blocks(
        truth_key, public.counter_schedule[0], public.nonce, BLOCK_COUNT
    )
    if reproduced != public.output_blocks:
        raise O1C113RunError("historical truth fails eight-block verification")

    truth_packed = evaluate_candidate_assignments(runtime, (truth_key,), public)
    truth_results: dict[str, object] = {}
    rank_lookup: dict[str, dict[int, int]] = {}
    for control in CONTROLS:
        truth_scores = score_assignments(truth_packed, registry, control)[:, 0]
        ranked = score_truth_against_decoys(
            truth_scores, raw_scores[control], registry=registry, prefixes=PREFIXES
        )
        rank_lookup[control] = {
            prefix: ranked.prefix_ranks[prefix].rank for prefix in PREFIXES
        }
        truth_results[control] = {
            "truth_lineage_scores": truth_scores.tolist(),
            **ranked.describe(),
        }

    if truth_collision:
        classification = CONTAMINATED_CLASSIFICATION
        gate_result: dict[str, object] = {
            "selected_classification": classification,
            "truth_decoy_collision": True,
        }
    else:
        configured_gates = _mapping(config["gates"], "gates")
        classification, gate_result = _classification(
            rank_lookup,
            strong_maximum=_positive_integer(
                _mapping(configured_gates["strong"], "strong gate").get(
                    "maximum_primary_rank"
                ),
                "strong maximum rank",
            ),
            breadcrumb_maximum=_positive_integer(
                _mapping(configured_gates["breadcrumb"], "breadcrumb gate").get(
                    "maximum_primary_rank"
                ),
                "breadcrumb maximum rank",
            ),
        )

    wall_seconds = time.perf_counter() - wall_start
    cpu_seconds = time.process_time() - cpu_start
    peak_rss_bytes = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    budgets = _mapping(config["budgets"], "budgets")
    maximum_peak_rss = _positive_integer(
        budgets.get("maximum_peak_rss_bytes"), "RSS budget"
    )
    maximum_wall = _positive_integer(
        budgets.get("maximum_wall_seconds"), "wall budget"
    )
    resource_compliant = (
        peak_rss_bytes <= maximum_peak_rss and wall_seconds <= maximum_wall
    )
    scientific_classification = classification
    if not resource_compliant:
        classification = RESOURCE_CLASSIFICATION

    result = {
        "schema": RESULT_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "claim_level": config["claim_level"],
        "classification": classification,
        "scientific_classification": scientific_classification,
        "classification_gates": gate_result,
        "capsule": str(capsule.relative_to(base)),
        "config_sha256": config_sha256,
        "score_freeze_sha256": freeze_sha256,
        "public_view_sha256": public.digest(),
        "truth_source": {
            "historical_reveal_file_reads_during_run": 1,
            "historical_reveal_file_sha256": reveal_expected_sha256,
            "reveal_sha256": reveal.get("reveal_sha256"),
            "truth_key_sha256": _sha256(truth_key),
            "truth_key_bytes_published": 0,
            "score_freeze_existed_before_run_read": True,
            **dict(_mapping(config["lifecycle_audit"], "lifecycle audit")),
        },
        "population": {
            "decoy_count": DECOY_COUNT,
            "joint_count": DECOY_COUNT + 1,
            "truth_decoy_collision": truth_collision,
        },
        "reader_results": truth_results,
        "rank_summary": {
            control: {str(prefix): rank for prefix, rank in ranks.items()}
            for control, ranks in rank_lookup.items()
        },
        "orthogonality": {
            "o1c57_prefix8_vs_o1c113_primary_prefix23_spearman": orthogonality
        },
        "resource": {
            "compliant": resource_compliant,
            "wall_seconds": wall_seconds,
            "cpu_seconds": cpu_seconds,
            "peak_rss_bytes": peak_rss_bytes,
            "budget_peak_rss_bytes": maximum_peak_rss,
            "budget_wall_seconds": maximum_wall,
            "native_solver_calls": 0,
            "science_solver_calls": 0,
            "page_burns": 0,
            "fresh_targets": 0,
            "gpu_calls": 0,
            "mps_calls": 0,
        },
        "claim_boundary": {
            "result_is_retrospective": True,
            "fresh_attacker_valid_claim": False,
            "independent_key_recovery": False,
            "posterior_authorized": False,
            "attacker_valid_entropy_gain_bits": 0.0,
            "sota_recovery_claim": False,
            "page23_unburned": True,
        },
        "next_action": config["next_action"],
        "started_utc": started_utc.isoformat(),
        "completed_utc": datetime.now(timezone.utc).isoformat(),
    }
    result_payload = canonical_json_bytes(result)
    _write_capsule(capsule / "result.json", result_payload)
    resource_payload = canonical_json_bytes(
        {
            "schema": RESOURCE_SCHEMA,
            "attempt_id": ATTEMPT_ID,
            **cast(Mapping[str, object], result["resource"]),
        }
    )
    _write_capsule(capsule / "resource.json", resource_payload)
    _write_capsule(capsule / "config.json", config_payload)
    command = (
        "PYTHONPATH=src .venv/bin/python -m "
        "o1_crypto_lab.o1c113_lineage_maximin_rank_run "
        f"--config {resolved_config.relative_to(base)}\n"
    ).encode("utf-8")
    _write_capsule(capsule / "command.txt", command)
    run_note = (
        f"# {ATTEMPT_ID}\n\n"
        f"Classification: `{classification}`\n\n"
        f"Primary full-prefix rank: "
        f"`{rank_lookup[PRIMARY_CONTROL][PREFIXES[-1]]}/{DECOY_COUNT + 1}`\n\n"
        "Page 23 remained unburned; no solver, GPU, MPS, or fresh-target call ran.\n"
    ).encode("utf-8")
    _write_capsule(capsule / "RUN.md", run_note)
    manifest_payload = _manifest(capsule)
    _write_capsule(capsule / "artifacts.sha256", manifest_payload)

    outputs = _mapping(config["outputs"], "outputs")
    authoritative = _mapping(outputs["authoritative_result"], "output result")
    authoritative_path = _relative_path(
        base, authoritative["path"], "authoritative result"
    )
    if authoritative_path != base / DEFAULT_RESULT_RELATIVE:
        raise O1C113RunError("authoritative result path differs")
    _atomic_new(authoritative_path, result_payload)
    for path in sorted(item for item in capsule.rglob("*") if item.is_file()):
        path.chmod(0o444)
    return capsule


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_RELATIVE))
    arguments = parser.parse_args(argv)
    capsule = run_o1c113(arguments.config)
    print(capsule)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "BREADCRUMB_CLASSIFICATION",
    "CONFIG_SCHEMA",
    "CONTAMINATED_CLASSIFICATION",
    "DEFAULT_CONFIG_RELATIVE",
    "DEFAULT_RESULT_RELATIVE",
    "FREEZE_SCHEMA",
    "NULL_CLASSIFICATION",
    "O1C113RunError",
    "RESOURCE_CLASSIFICATION",
    "RESULT_SCHEMA",
    "STRONG_CLASSIFICATION",
    "_candidate_keys",
    "_classification",
    "_f64_payload",
    "_rank_correlation",
    "run_o1c113",
]
