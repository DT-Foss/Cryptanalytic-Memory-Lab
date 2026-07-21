"""BUILD-only P8 certified-domain conversion for the frozen O1C-0043 score.

The native helper parses a verified public Full256 CNF once per target/arm and
forks 256 pristine children.  Each child fixes the same eight public-selected
key variables, leaving 248 bits unknown.  Only UNSAT removes a cell.
"""

from __future__ import annotations

import hashlib
import json
import math
import resource
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence

import numpy as np

from o1_crypto_lab.cadical_sensor import sha256_file
from o1_crypto_lab.criticality_potential import (
    CriticalityPotentialField,
    compile_criticality_potential,
    score_potential_assignment,
)
from o1_crypto_lab.full256_cnf import (
    verify_full256_instance,
    write_full256_instance,
)
from o1_crypto_lab.full256_forward_assignment import compile_full256_forward_read_plan
from o1_crypto_lab.full256_proof_pool import make_deterministic_known_target
from o1_crypto_lab.living_inverse import PublicTargetView, key_bits
from o1_crypto_lab.o1_relational_search import (
    build_native_guided_search,
    model_matches_public,
)
from o1_crypto_lab.o1c41_antecedent_chain_rank_run import _candidate_keys
from o1_crypto_lab.o1c43_parent_criticality_rank_run import (
    _extract_sidecar_public,
    _score_runtime,
    _standardize_vector,
)
from o1_crypto_lab.proof_parent_criticality import (
    FEATURE_NAMES,
    ParentCriticalityField,
    parent_criticality_features,
    requested_parent_criticality_variables,
)
from o1_crypto_lab.relation_candidate_rank import array_sha256


ATTEMPT_ID = "SCRATCH-FROZEN-SCORE-P8-DOMAIN-A"
SCHEMA = "o1-256-frozen-score-p8-domain-screen-v1"
NATIVE_HEADER_SCHEMA = "o1-256-cadical-p8-domain-batch-header-v1"
NATIVE_CELL_SCHEMA = "o1-256-cadical-p8-domain-cell-v1"
ROOT = Path(__file__).resolve().parents[1]
CAPSULE = ROOT / "runs/20260718_233458_O1C-0043_parent-criticality-rank-v1"
CONFIG_PATH = CAPSULE / "config.json"
FREEZE_PATH = CAPSULE / "build_reader_freeze.json"
NATIVE_SOURCE = ROOT / "scratch/cadical_o1_p8_domain_batch.cpp"
CONTRACT_PATH = ROOT / "research/NEXT_ACTIONS.md"
CONTRACT_BEGIN = b"<!-- P8-DOMAIN-CONTRACT-BEGIN -->\n"
CONTRACT_END = b"<!-- P8-DOMAIN-CONTRACT-END -->\n"
CONTRACT_SHA256 = "ed5b9aecb3b6b45395c148d8c405dac08d3df7be8577f70aa7d0b6fb5ddd92e5"
BUILD_SEED = 180_018_180_018
BUILD_INDICES = (0, 1, 2, 3)
ARMS = ("identity", "primary", "key_rotated", "clause_rotated")
EARLY_ARMS = ("identity", "primary")
POTENTIAL_ARMS = ARMS[1:]
CONFLICT_LIMIT = 512
KEY_VARIABLES = 256
PARTITION_WIDTH = 8
CELL_COUNT = 1 << PARTITION_WIDTH
RESIDUAL_BITS = KEY_VARIABLES - PARTITION_WIDTH
READER_SHA256 = "c4149a4695b13efac42268162f8381956c9616f24f25741abbce8d46be6f4d30"
MAXIMUM_PEAK_RSS_BYTES = 536_870_912
EARLY_MAXIMUM_WALL_SECONDS = 300.0
FULL_MAXIMUM_WALL_SECONDS = 1_200.0


class P8DomainError(RuntimeError):
    """A frozen source, native cell transcript, or lifecycle invariant differs."""


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _read_json(path: Path) -> dict[str, object]:
    def reject_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise P8DomainError(f"duplicate JSON key in {path}")
            result[key] = value
        return result

    try:
        value = json.loads(
            path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicates
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise P8DomainError(f"cannot read exact JSON {path}") from exc
    if not isinstance(value, dict):
        raise P8DomainError(f"JSON root differs in {path}")
    return value


def _mapping(value: object, name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise P8DomainError(f"{name} is not an object")
    return value


def _dictionary(value: object, name: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise P8DomainError(f"{name} is not a mutable object")
    return value


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise P8DomainError(f"{name} is not an integer")
    return value


def _integer_list(value: object, name: str) -> list[int]:
    if not isinstance(value, list):
        raise P8DomainError(f"{name} is not an integer list")
    return [_integer(item, f"{name}[{index}]") for index, item in enumerate(value)]


def _feature_vector(value: object, name: str) -> np.ndarray:
    try:
        vector = np.asarray(value, dtype=np.float64)
    except (TypeError, ValueError) as exc:
        raise P8DomainError(f"{name} is not a numeric vector") from exc
    if vector.shape != (len(FEATURE_NAMES),) or not np.all(np.isfinite(vector)):
        raise P8DomainError(f"{name} shape or values differ")
    return vector


def _contract_bytes() -> bytes:
    payload = CONTRACT_PATH.read_bytes()
    if payload.count(CONTRACT_BEGIN) != 1 or payload.count(CONTRACT_END) != 1:
        raise P8DomainError("P8 contract markers differ")
    start = payload.index(CONTRACT_BEGIN) + len(CONTRACT_BEGIN)
    end = payload.index(CONTRACT_END, start)
    contract = payload[start:end]
    if not contract.startswith(b"### Frozen P8 domain contract\n"):
        raise P8DomainError("P8 contract body differs")
    return contract


def _peak_rss_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)


def _children_cpu_seconds() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return float(usage.ru_utime + usage.ru_stime)


def _field_paths() -> tuple[Path, ...]:
    return tuple(CAPSULE / f"fields/build-{index:04d}.bin" for index in BUILD_INDICES)


def _load_sources() -> tuple[
    dict[str, object],
    tuple[ParentCriticalityField, ...],
    tuple[PublicTargetView, ...],
    Path,
    Path,
]:
    config = _read_json(CONFIG_PATH)
    freeze = _read_json(FREEZE_PATH)
    if (
        config.get("attempt_id") != "O1C-0043"
        or freeze.get("schema") != "o1-256-parent-criticality-build-reader-freeze-v1"
        or freeze.get("reader_sha256") != READER_SHA256
        or config.get("corpus", {}).get("build_indices") != list(BUILD_INDICES)  # type: ignore[union-attr]
    ):
        raise P8DomainError("O1C-0043 freeze identity differs")
    source = _mapping(config.get("source"), "config.source")
    expected = _mapping(source.get("expected_sha256"), "config.source.expected_sha256")
    template = ROOT / str(source["template"])
    semantic_map = ROOT / str(source["semantic_map"])
    for name, path in (("template", template), ("semantic_map", semantic_map)):
        if sha256_file(path) != expected.get(name):
            raise P8DomainError(f"{name} source hash differs")
    corpus = _mapping(config.get("corpus"), "config.corpus")
    sidecars_raw = corpus.get("build_sidecars")
    if not isinstance(sidecars_raw, list) or len(sidecars_raw) != 4:
        raise P8DomainError("BUILD sidecar inventory differs")
    publics = tuple(
        _extract_sidecar_public(ROOT / str(raw), f"build-{index:04d}")
        for index, raw in zip(BUILD_INDICES, sidecars_raw, strict=True)
    )
    fields = tuple(
        ParentCriticalityField.from_bytes(path.read_bytes()) for path in _field_paths()
    )
    rows = freeze.get("build_targets")
    if not isinstance(rows, list) or len(rows) != 4:
        raise P8DomainError("BUILD freeze rows differ")
    for index, (field, public, path, row_raw) in enumerate(
        zip(fields, publics, _field_paths(), rows, strict=True)
    ):
        row = _mapping(row_raw, f"build_targets[{index}]")
        described = _mapping(row.get("field"), f"build_targets[{index}].field")
        if (
            row.get("target_id") != f"build-{index:04d}"
            or row.get("public_view_sha256") != public.digest()
            or row.get("truth_key_sha256") is None
            or described.get("state_sha256") != field.state_sha256
            or sha256_file(path) != field.state_sha256
            or described.get("factor_file_sha256")
            != hashlib.sha256(field.factor_file_bytes()).hexdigest()
        ):
            raise P8DomainError(f"BUILD-{index:04d} field/public freeze differs")
    return freeze, fields, publics, template, semantic_map


def _selected_coordinates(
    fields: Sequence[ParentCriticalityField],
) -> tuple[tuple[int, ...], dict[int, int]]:
    support: defaultdict[int, int] = defaultdict(int)
    for field in fields:
        for factor in field.factors:
            support[factor.key_variable] += abs(factor.score_units)
    if any(variable not in range(1, 257) for variable in support):
        raise P8DomainError("field support includes non-key coordinate")
    priority = sorted(support, key=lambda variable: (-support[variable], variable))
    if len(priority) < PARTITION_WIDTH:
        raise P8DomainError("fewer than eight supported key coordinates")
    selected = tuple(sorted(priority[:PARTITION_WIDTH]))
    if len(selected) != 8 or len(set(selected)) != 8:
        raise P8DomainError("P8 coordinate selection differs")
    return selected, dict(sorted(support.items()))


def _write_potential(path: Path, potential: CriticalityPotentialField) -> str:
    payload = potential.to_bytes()
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def _write_decision_variables(
    path: Path, field: ParentCriticalityField
) -> tuple[int, str]:
    variables = tuple(sorted({factor.key_variable for factor in field.factors}))
    if not variables or any(variable not in range(1, 257) for variable in variables):
        raise P8DomainError("potential decision-variable scope differs")
    payload = "".join(f"{variable}\n" for variable in variables).encode("ascii")
    path.write_bytes(payload)
    return len(variables), hashlib.sha256(payload).hexdigest()


def _parse_native_output(
    payload: str,
    *,
    mode: str,
    coordinates: tuple[int, ...],
    public: PublicTargetView,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    try:
        values = [json.loads(line) for line in payload.splitlines() if line]
    except json.JSONDecodeError as exc:
        raise P8DomainError("native P8 output is not JSONL") from exc
    if len(values) != CELL_COUNT + 1 or not all(
        isinstance(value, dict) for value in values
    ):
        raise P8DomainError("native P8 row count differs")
    header = values[0]
    if (
        header.get("schema") != NATIVE_HEADER_SCHEMA
        or header.get("mode") != mode
        or header.get("cadical_version") != "3.0.0"
        or header.get("coordinates") != list(coordinates)
        or header.get("conflict_limit") != CONFLICT_LIMIT
        or header.get("seed") != 0
        or header.get("cell_count") != CELL_COUNT
        or header.get("branch_isolation") != "single-threaded-posix-fork-cow"
    ):
        raise P8DomainError("native P8 header differs")
    rows: list[dict[str, object]] = []
    for mask, row in enumerate(values[1:]):
        if (
            row.get("schema") != NATIVE_CELL_SCHEMA
            or row.get("mask") != mask
            or row.get("status") not in (0, 10, 20)
            or any(
                isinstance(row.get(name), bool)
                or not isinstance(row.get(name), int)
                or int(row[name]) < 0
                for name in (
                    "conflicts",
                    "decisions",
                    "propagations",
                    "wall_microseconds",
                    "peak_rss_bytes",
                )
            )
        ):
            raise P8DomainError(f"native P8 cell {mask} differs")
        model_hex = row.get("key_model_hex")
        if row["status"] == 10:
            if not isinstance(model_hex, str) or len(model_hex) != 64:
                raise P8DomainError("SAT P8 cell lacks a key")
            try:
                model = bytes.fromhex(model_hex)
            except ValueError as exc:
                raise P8DomainError("SAT P8 key encoding differs") from exc
            if not model_matches_public(model, public):
                raise P8DomainError("SAT P8 key fails independent public verification")
        elif model_hex is not None:
            raise P8DomainError("non-SAT P8 cell contains a key")
        rows.append(dict(row))
    return dict(header), rows


def _run_arm(
    *,
    executable: Path,
    cnf: Path,
    name: str,
    coordinates: tuple[int, ...],
    public: PublicTargetView,
    potential_path: Path | None,
    decision_path: Path | None,
    timeout_seconds: float,
) -> dict[str, object]:
    mode = "internal" if name == "identity" else "potential"
    command = [
        str(executable),
        "--cnf",
        str(cnf),
        "--mode",
        mode,
        "--coordinates",
        ",".join(str(value) for value in coordinates),
        "--conflict-limit",
        str(CONFLICT_LIMIT),
        "--seed",
        "0",
    ]
    if mode == "potential":
        if potential_path is None or decision_path is None:
            raise P8DomainError("potential arm lacks frozen files")
        command.extend(
            [
                "--potential",
                str(potential_path),
                "--decision-variables",
                str(decision_path),
            ]
        )
    elif potential_path is not None or decision_path is not None:
        raise P8DomainError("identity arm received a potential")
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise P8DomainError(f"native P8 {name} execution failed") from exc
    if completed.returncode != 0:
        detail = completed.stderr.strip() or "no native error detail"
        raise P8DomainError(f"native P8 {name} failed: {detail}")
    if completed.stderr.strip():
        raise P8DomainError(f"native P8 {name} emitted stderr")
    header, rows = _parse_native_output(
        completed.stdout, mode=mode, coordinates=coordinates, public=public
    )
    raw_frozen = {"header": header, "rows": rows}
    raw_transcript = _canonical_bytes(raw_frozen)
    scientific_rows = [
        {
            key: value
            for key, value in row.items()
            if key not in {"wall_microseconds", "peak_rss_bytes"}
        }
        for row in rows
    ]
    scientific_transcript = _canonical_bytes(
        {"header": header, "rows": scientific_rows}
    )
    unsat = [_integer(row["mask"], "cell.mask") for row in rows if row["status"] == 20]
    sat = [_integer(row["mask"], "cell.mask") for row in rows if row["status"] == 10]
    unknown = [_integer(row["mask"], "cell.mask") for row in rows if row["status"] == 0]
    if sorted((*unsat, *sat, *unknown)) != list(range(CELL_COUNT)):
        raise P8DomainError("native P8 status partition differs")
    return {
        "name": name,
        "mode": mode,
        "transcript_sha256": hashlib.sha256(scientific_transcript).hexdigest(),
        "raw_transcript_sha256": hashlib.sha256(raw_transcript).hexdigest(),
        "native_header": header,
        "rows": rows,
        "unsat_masks": unsat,
        "sat_masks": sat,
        "unknown_masks": unknown,
        "verified_sat_keys": [
            {
                "mask": _integer(row["mask"], "SAT cell.mask"),
                "key_hex": row["key_model_hex"],
            }
            for row in rows
            if row["status"] == 10
        ],
        "unsat_count": len(unsat),
        "sat_count": len(sat),
        "unknown_count": len(unknown),
        "survivor_count": CELL_COUNT - len(unsat),
        "ambient_remaining_domain_bits": RESIDUAL_BITS
        + math.log2(CELL_COUNT - len(unsat)),
        "total_conflicts": sum(
            _integer(row["conflicts"], "cell.conflicts") for row in rows
        ),
        "total_decisions": sum(
            _integer(row["decisions"], "cell.decisions") for row in rows
        ),
        "total_propagations": sum(
            _integer(row["propagations"], "cell.propagations") for row in rows
        ),
        "native_wall_microseconds_sum": sum(
            _integer(row["wall_microseconds"], "cell.wall_microseconds") for row in rows
        ),
        "maximum_child_peak_rss_bytes": max(
            _integer(row["peak_rss_bytes"], "cell.peak_rss_bytes") for row in rows
        ),
    }


def _calibrated_potentials(
    *,
    target_index: int,
    natural: ParentCriticalityField,
    public: PublicTargetView,
    semantic_map: Path,
    freeze: Mapping[str, object],
    reader: np.ndarray,
    all_arms: bool,
) -> tuple[
    dict[str, CriticalityPotentialField],
    dict[str, object],
    dict[str, ParentCriticalityField],
]:
    build_rows = freeze.get("build_targets")
    if not isinstance(build_rows, list):
        raise P8DomainError("BUILD calibration rows differ")
    row = _mapping(build_rows[target_index], f"build_targets[{target_index}]")
    primary_mean = _feature_vector(
        row.get("feature_mean"), f"build_targets[{target_index}].feature_mean"
    )
    primary_std = _feature_vector(
        row.get("feature_std"), f"build_targets[{target_index}].feature_std"
    )
    primary = compile_criticality_potential(
        natural,
        feature_mean=primary_mean,
        feature_std=primary_std,
        reader=reader,
    )
    potentials = {"primary": primary}
    materialized_fields = {"primary": natural}
    calibration: dict[str, object] = {
        "primary": {
            "source": "frozen_o1c43_build_row",
            "feature_mean": primary_mean.tolist(),
            "feature_std": primary_std.tolist(),
        }
    }
    equivalence_keys = _candidate_keys(
        "P8-potential-equivalence-v1", public.digest(), 32
    )

    def verify_equivalence(
        name: str,
        field: ParentCriticalityField,
        potential: CriticalityPotentialField,
        mean: np.ndarray,
        std: np.ndarray,
    ) -> dict[str, object]:
        plan = compile_full256_forward_read_plan(
            semantic_map, requested_parent_criticality_variables((field,))
        )
        expected_scores: list[float] = []
        compiled_scores: list[float] = []
        for key in equivalence_keys:
            assignment = plan.evaluate(
                key=key,
                counter=public.counter_schedule[0],
                nonce=public.nonce,
            )
            features = parent_criticality_features(field, assignment)
            expected_scores.append(
                float(np.dot(_standardize_vector(features, mean, std), reader))
            )
            compiled_scores.append(score_potential_assignment(potential, assignment))
        errors = np.abs(
            np.asarray(expected_scores, dtype=np.float64)
            - np.asarray(compiled_scores, dtype=np.float64)
        )
        maximum_error = float(np.max(errors))
        if maximum_error > 1e-12:
            raise P8DomainError(f"{name} compiled potential equivalence differs")
        return {
            "candidate_count": len(equivalence_keys),
            "candidate_keys_sha256": hashlib.sha256(
                b"".join(equivalence_keys)
            ).hexdigest(),
            "expected_scores_sha256": array_sha256(
                np.asarray(expected_scores, dtype=np.float64), "<f8"
            ),
            "compiled_scores_sha256": array_sha256(
                np.asarray(compiled_scores, dtype=np.float64), "<f8"
            ),
            "maximum_abs_error": maximum_error,
            "within_1e_12": True,
        }

    _dictionary(calibration["primary"], "primary calibration")[
        "compiled_score_equivalence"
    ] = verify_equivalence("primary", natural, primary, primary_mean, primary_std)
    if not all_arms:
        return potentials, calibration, materialized_fields
    keys = _candidate_keys("O1C43-parent-criticality-decoy-v1", public.digest(), 4096)
    runtime = _score_runtime(
        natural=natural,
        public=public,
        semantic_map=semantic_map,
        keys=keys,
        reader=reader,
    )
    fields = _mapping(runtime.get("fields"), "score_runtime.fields")
    means = _mapping(runtime.get("means"), "score_runtime.means")
    stds = _mapping(runtime.get("stds"), "score_runtime.stds")
    if not np.array_equal(
        _feature_vector(means["primary"], "primary mean"), primary_mean
    ):
        raise P8DomainError("recomputed primary feature mean differs")
    if not np.array_equal(_feature_vector(stds["primary"], "primary std"), primary_std):
        raise P8DomainError("recomputed primary feature std differs")
    for name in ("key_rotated", "clause_rotated"):
        field = fields[name]
        if not isinstance(field, ParentCriticalityField):
            raise P8DomainError(f"{name} transformed field differs")
        materialized_fields[name] = field
        transformed_mean = _feature_vector(means[name], f"{name} mean")
        transformed_std = _feature_vector(stds[name], f"{name} std")
        potentials[name] = compile_criticality_potential(
            field,
            feature_mean=transformed_mean,
            feature_std=transformed_std,
            reader=reader,
        )
        calibration[name] = {
            "source": "deterministic_o1c43_decoy_recalibration",
            "candidate_keys_sha256": hashlib.sha256(b"".join(keys)).hexdigest(),
            "feature_mean": transformed_mean.tolist(),
            "feature_std": transformed_std.tolist(),
            "compiled_score_equivalence": verify_equivalence(
                name,
                field,
                potentials[name],
                transformed_mean,
                transformed_std,
            ),
        }
    return potentials, calibration, materialized_fields


def _truth_mask(key: bytes, coordinates: Sequence[int]) -> int:
    bits = key_bits(key)
    mask = 0
    for offset, variable in enumerate(coordinates):
        mask |= int(bits[variable - 1]) << offset
    return mask


def _freeze_arm(arm: Mapping[str, object]) -> dict[str, object]:
    dynamic = {
        "rows",
        "raw_transcript_sha256",
        "native_wall_microseconds_sum",
        "maximum_child_peak_rss_bytes",
    }
    return {key: value for key, value in arm.items() if key not in dynamic}


def _compact_arm(arm: dict[str, object]) -> None:
    arm.pop("rows", None)
    arm.pop("unknown_masks", None)


def _pre_label_target_payload(
    target: Mapping[str, object], coordinates: Sequence[int]
) -> dict[str, object]:
    arms = _mapping(target.get("arms"), "target.arms")
    potentials = _mapping(target.get("potentials"), "target.potentials")
    return {
        "target_id": target.get("target_id"),
        "public_view_sha256": target.get("public_view_sha256"),
        "instance_sha256": target.get("instance_sha256"),
        "coordinates": list(coordinates),
        "potentials": potentials,
        "arms": {
            name: _freeze_arm(_mapping(arm, f"target.arms.{name}"))
            for name, arm in arms.items()
        },
    }


def _scientific_payload(result: Mapping[str, object]) -> dict[str, object]:
    excluded = {"recorded_at", "completed_at", "resources", "source", "reproducibility"}

    def strip_dynamic(value: object) -> object:
        if isinstance(value, Mapping):
            return {
                key: strip_dynamic(item)
                for key, item in value.items()
                if key
                not in {
                    "raw_transcript_sha256",
                    "native_wall_microseconds_sum",
                    "maximum_child_peak_rss_bytes",
                }
            }
        if isinstance(value, list):
            return [strip_dynamic(item) for item in value]
        return value

    return {
        key: strip_dynamic(value)
        for key, value in result.items()
        if key not in excluded
    }


def _self_check() -> str:
    coordinates = (1, 2, 3, 4, 5, 6, 7, 8)
    for mask in range(256):
        rebuilt = sum(((mask >> offset) & 1) << offset for offset in range(8))
        if rebuilt != mask:
            raise P8DomainError("mask self-check failed")
    synthetic = {
        "coordinates": coordinates,
        "cell_count": 256,
        "residual_bits": 248,
        "gain": math.log2(256 / 255),
    }
    return hashlib.sha256(_canonical_bytes(synthetic)).hexdigest()


def run() -> dict[str, object]:
    if CONTRACT_SHA256 == "PENDING":
        raise P8DomainError("P8 contract hash has not been frozen")
    contract = _contract_bytes()
    if hashlib.sha256(contract).hexdigest() != CONTRACT_SHA256:
        raise P8DomainError("P8 contract hash differs")
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started = time.perf_counter()
    cpu_started = time.process_time()
    child_cpu_started = _children_cpu_seconds()
    freeze, fields, publics, template, semantic_map = _load_sources()
    if not NATIVE_SOURCE.is_file():
        raise P8DomainError("P8 native source is absent")
    coordinates, support = _selected_coordinates(fields)
    reader = np.asarray(freeze.get("reader_l2"), dtype=np.float64)
    if (
        reader.shape != (len(FEATURE_NAMES),)
        or not np.all(np.isfinite(reader))
        or array_sha256(reader, "<f8") != READER_SHA256
    ):
        raise P8DomainError("retained reader bytes differ")

    target_results: list[dict[str, object]] = []
    early_continued = False
    total_native_batches = 0
    total_cells = 0
    maximum_native_peak = 0
    all_transcript_hashes: list[str] = []
    build_rows = freeze.get("build_targets")
    if not isinstance(build_rows, list):
        raise P8DomainError("BUILD freeze rows differ")

    with tempfile.TemporaryDirectory(prefix="o1-p8-domain-") as temporary:
        workspace = Path(temporary)
        native_build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-o1-p8-domain-batch",
        )

        def run_target(
            target_index: int,
            names: Sequence[str],
            *,
            total_wall_budget_seconds: float,
        ) -> dict[str, object]:
            nonlocal total_native_batches, total_cells, maximum_native_peak
            public = publics[target_index]
            natural = fields[target_index]
            all_arms = any(name in {"key_rotated", "clause_rotated"} for name in names)
            potentials, calibration, potential_fields = _calibrated_potentials(
                target_index=target_index,
                natural=natural,
                public=public,
                semantic_map=semantic_map,
                freeze=freeze,
                reader=reader,
                all_arms=all_arms,
            )
            cnf = workspace / f"build-{target_index:04d}.cnf"
            report = workspace / f"build-{target_index:04d}.instance.json"
            instance = write_full256_instance(
                template,
                semantic_map,
                cnf,
                counter=public.counter_schedule[0],
                nonce=public.nonce,
                output=public.output_blocks[0],
                report_path=report,
            )
            verification = verify_full256_instance(cnf, template, semantic_map, report)
            expected_row = _mapping(
                build_rows[target_index], f"build_targets[{target_index}]"
            )
            if (
                instance.key_unit_clause_count != 0
                or instance.assumption_unit_clause_count != 0
                or verification.get("ok") is not True
                or instance.instance_sha256 != expected_row.get("instance_sha256")
            ):
                raise P8DomainError(f"BUILD-{target_index:04d} public CNF differs")
            potential_paths: dict[str, Path] = {}
            decision_paths: dict[str, Path] = {}
            potential_meta: dict[str, object] = {}
            for name, potential in potentials.items():
                potential_path = workspace / f"build-{target_index:04d}-{name}.pot"
                decision_path = workspace / f"build-{target_index:04d}-{name}.vars"
                potential_sha = _write_potential(potential_path, potential)
                field = potential_fields[name]
                decision_count, decision_sha = _write_decision_variables(
                    decision_path, field
                )
                potential_paths[name] = potential_path
                decision_paths[name] = decision_path
                potential_meta[name] = {
                    "potential": potential.describe(),
                    "potential_sha256": potential_sha,
                    "decision_variable_count": decision_count,
                    "decision_variables_sha256": decision_sha,
                    "calibration": calibration[name],
                }
            arms: dict[str, object] = {}
            for name in names:
                remaining_wall = total_wall_budget_seconds - (
                    time.perf_counter() - started
                )
                if remaining_wall <= 0.0:
                    raise P8DomainError("P8 total wall budget exhausted")
                arm = _run_arm(
                    executable=native_build.executable,
                    cnf=cnf,
                    name=name,
                    coordinates=coordinates,
                    public=public,
                    potential_path=potential_paths.get(name),
                    decision_path=decision_paths.get(name),
                    timeout_seconds=min(300.0, remaining_wall),
                )
                arms[name] = arm
                all_transcript_hashes.append(str(arm["transcript_sha256"]))
                total_native_batches += 1
                total_cells += CELL_COUNT
                maximum_native_peak = max(
                    maximum_native_peak,
                    _integer(
                        arm["maximum_child_peak_rss_bytes"],
                        "arm.maximum_child_peak_rss_bytes",
                    ),
                )
            target: dict[str, object] = {
                "target_id": f"build-{target_index:04d}",
                "target_index": target_index,
                "public_view_sha256": public.digest(),
                "instance_sha256": instance.instance_sha256,
                "instance_report_sha256": sha256_file(report),
                "potentials": potential_meta,
                "arms": arms,
            }
            target["pre_label_freeze_sha256"] = hashlib.sha256(
                _canonical_bytes(_pre_label_target_payload(target, coordinates))
            ).hexdigest()
            return target

        early = run_target(
            0,
            EARLY_ARMS,
            total_wall_budget_seconds=EARLY_MAXIMUM_WALL_SECONDS,
        )
        target_results.append(early)
        early_arms = _mapping(early["arms"], "early.arms")
        identity_survivors = _integer(
            _mapping(early_arms["identity"], "identity")["survivor_count"],
            "identity.survivor_count",
        )
        primary_survivors = _integer(
            _mapping(early_arms["primary"], "primary")["survivor_count"],
            "primary.survivor_count",
        )
        identity_unsat = CELL_COUNT - identity_survivors
        primary_unsat = CELL_COUNT - primary_survivors
        if identity_unsat == 0 and primary_unsat == 0:
            early_classification = "NO_COARSE_DOMAIN_ACTIVATION"
        elif primary_survivors >= identity_survivors:
            early_classification = "NO_PRIMARY_COARSE_DOMAIN_ADVANTAGE"
        else:
            early_classification = "PRIMARY_COARSE_DOMAIN_ADVANTAGE"
            early_continued = True
            # Replace BUILD-0000 with a complete four-arm result, then continue.
            controls = run_target(
                0,
                ("key_rotated", "clause_rotated"),
                total_wall_budget_seconds=FULL_MAXIMUM_WALL_SECONDS,
            )
            target_results[0]["pre_label_early_freeze_sha256"] = target_results[0][
                "pre_label_freeze_sha256"
            ]
            _dictionary(target_results[0]["arms"], "early.arms").update(
                _mapping(controls["arms"], "control.arms")
            )
            _dictionary(target_results[0]["potentials"], "early.potentials").update(
                _mapping(controls["potentials"], "control.potentials")
            )
            target_results[0]["pre_label_control_freeze_sha256"] = controls[
                "pre_label_freeze_sha256"
            ]
            target_results[0]["pre_label_freeze_sha256"] = hashlib.sha256(
                _canonical_bytes(
                    _pre_label_target_payload(target_results[0], coordinates)
                )
            ).hexdigest()
            for target_index in BUILD_INDICES[1:]:
                target_results.append(
                    run_target(
                        target_index,
                        ARMS,
                        total_wall_budget_seconds=FULL_MAXIMUM_WALL_SECONDS,
                    )
                )

        # The parent stays truth-free until every native transcript has frozen.
        global_transcript_freeze_sha256 = hashlib.sha256(
            _canonical_bytes(all_transcript_hashes)
        ).hexdigest()
        for target in target_results:
            target_index = _integer(target["target_index"], "target.target_index")
            known = make_deterministic_known_target(
                seed=BUILD_SEED, split="BUILD", index=target_index
            )
            expected = _mapping(
                build_rows[target_index], f"build_targets[{target_index}]"
            )
            if (
                known.target_id != target["target_id"]
                or known.key_sha256 != expected.get("truth_key_sha256")
                or known.public.digest() != target["public_view_sha256"]
            ):
                raise P8DomainError("late BUILD truth boundary differs")
            true_mask = _truth_mask(known._key, coordinates)
            target["truth_key_sha256"] = known.key_sha256
            target["truth_mask"] = true_mask
            for name, arm_raw in _mapping(target["arms"], "target.arms").items():
                arm = _dictionary(arm_raw, f"target.arms.{name}")
                if true_mask in _integer_list(
                    arm["unsat_masks"], f"target.arms.{name}.unsat_masks"
                ):
                    raise P8DomainError(f"{name} unsafely pruned the true P8 cell")
                rows = arm.get("rows")
                if not isinstance(rows, list) or len(rows) != CELL_COUNT:
                    raise P8DomainError(f"{name} native rows differ at truth reveal")
                arm["true_cell_survived"] = True
                arm["true_cell_status"] = _mapping(rows[true_mask], "true cell row")[
                    "status"
                ]
                verified = arm.get("verified_sat_keys")
                if not isinstance(verified, list):
                    raise P8DomainError(f"{name} verified SAT inventory differs")
                for model_raw in verified:
                    model = _dictionary(model_raw, f"{name} verified SAT model")
                    key_hex = model.get("key_hex")
                    if not isinstance(key_hex, str):
                        raise P8DomainError(f"{name} verified SAT key differs")
                    model["matches_build_truth"] = (
                        hashlib.sha256(bytes.fromhex(key_hex)).hexdigest()
                        == known.key_sha256
                    )

        gains: list[float] = []
        for target in target_results:
            arms = _mapping(target["arms"], "target.arms")
            identity_count = _integer(
                _mapping(arms["identity"], "identity")["survivor_count"],
                "identity.survivor_count",
            )
            primary_count = _integer(
                _mapping(arms["primary"], "primary")["survivor_count"],
                "primary.survivor_count",
            )
            gain = math.log2(identity_count / primary_count)
            target["primary_domain_gain_bits"] = gain
            gains.append(gain)

        mean_gain = float(np.mean(np.asarray(gains, dtype=np.float64)))
        strong = False
        breadcrumb = False
        if early_continued and len(target_results) == 4:
            pooled = {
                name: sum(
                    _integer(
                        _mapping(_mapping(target["arms"], "arms")[name], name)[
                            "survivor_count"
                        ],
                        f"{name}.survivor_count",
                    )
                    for target in target_results
                )
                for name in ARMS
            }
            strong = bool(
                mean_gain >= 0.25
                and all(gain >= 0.0 for gain in gains)
                and sum(gain > 0.0 for gain in gains) >= 3
                and pooled["primary"] < pooled["key_rotated"]
                and pooled["primary"] < pooled["clause_rotated"]
            )
            breadcrumb = bool(mean_gain > 0.0)
        else:
            pooled = {
                name: _integer(
                    _mapping(early_arms[name], name)["survivor_count"],
                    f"{name}.survivor_count",
                )
                for name in EARLY_ARMS
            }
        if strong:
            classification = "P8_CERTIFIED_DOMAIN_SIGNAL"
        elif breadcrumb:
            classification = "P8_CERTIFIED_DOMAIN_BREADCRUMB"
        elif early_continued:
            classification = "NO_TRANSFERABLE_P8_DOMAIN_SIGNAL"
        else:
            classification = early_classification

        sat_models: list[dict[str, object]] = []
        for target in target_results:
            for name, arm_raw in _mapping(target["arms"], "target.arms").items():
                arm = _mapping(arm_raw, name)
                verified = arm.get("verified_sat_keys")
                if not isinstance(verified, list):
                    raise P8DomainError(f"{name} verified SAT inventory differs")
                for model_raw in verified:
                    model = _mapping(model_raw, f"{name} verified SAT model")
                    sat_models.append(
                        {
                            "target_id": target["target_id"],
                            "arm": name,
                            "mask": model.get("mask"),
                            "key_hex": model.get("key_hex"),
                            "matches_build_truth": model.get("matches_build_truth"),
                        }
                    )
        primary_sat = [row for row in sat_models if row["arm"] == "primary"]
        primary_truth_recoveries = [
            row for row in primary_sat if row["matches_build_truth"] is True
        ]
        for target in target_results:
            for arm_raw in _mapping(target["arms"], "target.arms").values():
                _compact_arm(_dictionary(arm_raw, "target arm"))
        elapsed = time.perf_counter() - started
        cpu_seconds = time.process_time() - cpu_started
        child_cpu_seconds = _children_cpu_seconds() - child_cpu_started
        maximum_wall = (
            FULL_MAXIMUM_WALL_SECONDS if early_continued else EARLY_MAXIMUM_WALL_SECONDS
        )
        process_peak = _peak_rss_bytes()
        resources = {
            "wall_seconds": elapsed,
            "parent_cpu_seconds": cpu_seconds,
            "child_cpu_seconds": child_cpu_seconds,
            "native_batches": total_native_batches,
            "native_cells": total_cells,
            "requested_conflicts": total_cells * CONFLICT_LIMIT,
            "maximum_concurrent_cpu_processes": 2,
            "process_peak_rss_bytes": process_peak,
            "maximum_native_child_peak_rss_bytes": maximum_native_peak,
            "wall_budget_seconds": maximum_wall,
            "memory_budget_bytes": MAXIMUM_PEAK_RSS_BYTES,
            "budget_passed": elapsed <= maximum_wall
            and max(process_peak, maximum_native_peak) <= MAXIMUM_PEAK_RSS_BYTES,
            "page_burns": 0,
            "development_label_reads": 0,
            "fresh_targets": 0,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "mps_or_gpu": False,
        }
        completed_at = datetime.now().astimezone().isoformat(timespec="seconds")
        result: dict[str, object] = {
            "schema": SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "scope": "BUILD_ONLY_STAGE_A_CERTIFIED_P8_DOMAIN",
            "recorded_at": started_at,
            "completed_at": completed_at,
            "hypothesis": (
                "the frozen O1C-0043/O1C-0045 score potential certifies more "
                "coarse Full256 P8 cells UNSAT than matched internal search"
            ),
            "classification": classification,
            "mechanism": {
                "primitive": "RFC 8439 ChaCha20 block, 20 rounds",
                "unknown_key_bits": 256,
                "partition_coordinates_one_based": list(coordinates),
                "aggregate_coordinate_support": {
                    str(variable): support[variable] for variable in coordinates
                },
                "cell_count": CELL_COUNT,
                "fixed_bits_per_cell": PARTITION_WIDTH,
                "free_bits_per_cell": RESIDUAL_BITS,
                "keys_per_cell": "2^248",
                "conflict_limit_per_cell": CONFLICT_LIMIT,
                "branch_isolation": "single-threaded-posix-fork-cow",
                "reader_sha256": READER_SHA256,
            },
            "early_gate": {
                "target_id": "build-0000",
                "classification": early_classification,
                "identity_unsat_cells": identity_unsat,
                "primary_unsat_cells": primary_unsat,
                "continued": early_continued,
                "rule": (
                    "stop if both zero; continue full controls/panel only for "
                    "strictly fewer primary survivors"
                ),
            },
            "metrics": {
                "primary_domain_gain_bits_by_target": gains,
                "mean_primary_domain_gain_bits": mean_gain,
                "pooled_survivors": pooled,
                "strong_gate_passed": strong,
                "breadcrumb_gate_passed": breadcrumb,
                "publicly_verified_sat_models": len(sat_models),
                "publicly_verified_primary_sat_models": len(primary_sat),
                "primary_truth_key_recoveries": len(primary_truth_recoveries),
                "exact_key_recovery": bool(primary_truth_recoveries),
                "recovered_key_bits": 256 if primary_truth_recoveries else 0,
            },
            "claim_boundary": {
                "all_256_key_bits_unknown_at_search": True,
                "unsat_cell_removes_entire_2_pow_248_region": True,
                "in_sample_build_conversion": True,
                "transfer_claimed": False,
                "fresh_target_claimed": False,
                "comparative_primary_domain_gain_claimed": any(
                    gain > 0.0 for gain in gains
                ),
                "global_unknown_target_domain_reduction_claimed": False,
                "key_recovery_claimed": bool(primary_truth_recoveries),
            },
            "invariants": {
                "contract_sha256": CONTRACT_SHA256,
                "self_check_sha256": _self_check(),
                "global_transcript_freeze_sha256": global_transcript_freeze_sha256,
                "truth_materialized_after_all_native_transcripts": True,
                "true_cells_all_survived": True,
            },
            "targets": target_results,
            "resources": resources,
            "source": {
                "contract_path": str(CONTRACT_PATH.relative_to(ROOT)),
                "contract_document_sha256": sha256_file(CONTRACT_PATH),
                "screen_path": str(Path(__file__).resolve().relative_to(ROOT)),
                "screen_sha256": sha256_file(Path(__file__).resolve()),
                "native_path": str(NATIVE_SOURCE.relative_to(ROOT)),
                "native_sha256": sha256_file(NATIVE_SOURCE),
                "native_build": native_build.describe(),
                "o1c43_config_sha256": sha256_file(CONFIG_PATH),
                "o1c43_build_freeze_sha256": sha256_file(FREEZE_PATH),
                "template_sha256": sha256_file(template),
                "semantic_map_sha256": sha256_file(semantic_map),
                "field_sha256": [sha256_file(path) for path in _field_paths()],
            },
        }
        scientific_sha = hashlib.sha256(
            _canonical_bytes(_scientific_payload(result))
        ).hexdigest()
        result["reproducibility"] = {
            "canonical_json": "UTF-8; sorted keys; compact separators; no NaN",
            "scientific_payload_sha256": scientific_sha,
            "dynamic_timestamps_resources_and_source_hashes_excluded": True,
        }
        if (
            hashlib.sha256(_canonical_bytes(_scientific_payload(result))).hexdigest()
            != scientific_sha
        ):
            raise P8DomainError("P8 final scientific payload hash differs")
        if not resources["budget_passed"]:
            raise P8DomainError("P8 fixed resource budget exceeded")
        return result


def main() -> int:
    if len(sys.argv) != 1:
        raise P8DomainError("this fixed scratch accepts no arguments")
    result = run()
    sys.stdout.buffer.write(_canonical_bytes(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
