"""Run the frozen BUILD-only O1C-0117 chronological RUP experiment."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from collections.abc import Iterator
from typing import Mapping, Sequence, cast

import numpy as np

from .cadical_sensor import (
    ClauseProvenanceIndex,
    ProbeRecord,
    build_native_sensor,
    iter_native_probe_records,
    paired_records,
)
from .full256_cnf import write_full256_instance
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
    parse_sealed_build_field,
)
from .o1c117_chronological_rup import (
    CARRIER_BYTES,
    COMPOSED_DEPLOYMENT_BYTES,
    FEATURE_COUNT,
    FEATURE_ORDER,
    O1C114_BACKBONE_BYTES,
    POLES,
    READOUT_BYTES,
    SEMANTIC_BASIS_SHA256,
    ChronologicalRUPCarrier,
    ChronologicalRUPObserver,
    ChronologicalRUPReadout,
    FramedLedgerWriter,
    LedgerIdentity,
    observe_pairs,
)
from .o1c117_chronology_residual import (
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
from .proof_antecedent_relations import OriginalClauseTable
from .proof_parent_criticality import extract_parent_criticality_field


ATTEMPT_ID = "O1C-0117"
SLUG = "chronological-rup-v1"
CONFIG_SCHEMA = "o1-256-o1c117-chronological-rup-run-config-v1"
RESULT_SCHEMA = "o1-256-o1c117-chronological-rup-result-v1"
FEATURE_FREEZE_SCHEMA = "o1-256-o1c117-label-free-feature-freeze-v1"
INNER_FREEZE_SCHEMA = "o1-256-o1c117-inner-oof-freeze-v1"
RESULT_RELATIVE = Path(
    "research/O1C0117_CHRONOLOGICAL_RUP_RESULT_20260721.json"
)
TEMPLATE_RELATIVE = Path(
    "runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1/"
    "artifacts/cnf/full256_chacha20.cnf"
)
SEMANTIC_MAP_RELATIVE = Path(
    "runs/20260717_054138_O1C-0011_full256-public-cnf-foundation-v1/"
    "artifacts/cnf/full256_chacha20.map.json"
)
SENSOR_SOURCE_RELATIVE = Path("native/cadical_pair_sensor.cpp")
TRACER_HEADER_RELATIVE = Path("native/cadical_tracer_3_0_0.hpp")
DESIGN_RELATIVE = Path(
    "research/O1C0117_CHRONOLOGICAL_RUP_DESIGN_20260721.md"
)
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
INSTANCE_SHA256 = (
    "194270361440e9aaf9b2a213575b9788ad9f6defef80586cad5ace9c472e7ce2",
    "864acee4971c2eb060e4e1ecf6fbf20c5fc5b615c63b9f4c60ab278441a377c4",
    "15bd67b1a2dbb9704e0892e4b57440e7da4b611d679d0baa6ca2022cb750c63a",
    "7e6d299d91eae7dcaf2d5df481ab62249991459957bd59bf722d989c39def944",
)
CADICAL_HEADER_SHA256 = (
    "b7111690c61935b9c096d3701be59b3c3d26c555eab8e070f19eb2a97dc5d38c"
)
CADICAL_LIBRARY_SHA256 = (
    "44cae3728485b4fd5736ce7cb986021236652daeda9cca227a2c4ac17d3a8a7f"
)
CONFLICT_HORIZON = 16
SENSOR_SEED = 0
FIELD_CAPACITY = 8192
ARM_NAMES = ("primary", "inventory", "coordinate_rotated")


class O1C117RunError(RuntimeError):
    """A source seal, BUILD lifecycle, native stream, or result differs."""


@dataclass(frozen=True)
class LabelFreeTarget:
    """One target after all native, field, carrier and feature bytes are durable."""

    seal: BuildFieldSeal
    public: PublicTargetView
    local: LocalFeaturePanel
    primary: np.ndarray
    inventory: np.ndarray
    coordinate_rotated: np.ndarray
    primary_carrier: ChronologicalRUPCarrier
    inventory_carrier: ChronologicalRUPCarrier


def lab_root() -> Path:
    return Path(__file__).resolve().parents[2]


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
        raise O1C117RunError("value is not canonical JSON") from exc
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
        raise O1C117RunError(f"{label} must be an object")
    return cast(Mapping[str, object], value)


def _int_value(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise O1C117RunError(f"{label} must be an integer")
    return value


def _float_value(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise O1C117RunError(f"{label} must be finite numeric")
    converted = float(value)
    if not math.isfinite(converted):
        raise O1C117RunError(f"{label} must be finite numeric")
    return converted


def _read_regular(path: Path, label: str) -> bytes:
    try:
        metadata = path.lstat()
        payload = path.read_bytes()
    except OSError as exc:
        raise O1C117RunError(f"{label} is unreadable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise O1C117RunError(f"{label} is not a regular file")
    return payload


def _read_json(path: Path, label: str) -> Mapping[str, object]:
    try:
        return _json_object(json.loads(_read_regular(path, label)), label)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise O1C117RunError(f"{label} JSON differs") from exc


def _relative_path(root: Path, value: object, label: str) -> Path:
    if not isinstance(value, str) or not value or Path(value).is_absolute():
        raise O1C117RunError(f"{label} path differs")
    try:
        path = (root / value).resolve(strict=True)
    except OSError as exc:
        raise O1C117RunError(f"{label} path is unavailable") from exc
    if not path.is_relative_to(root):
        raise O1C117RunError(f"{label} escapes lab root")
    return path


def _write_bytes(path: Path, payload: bytes) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        raise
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


def _public_from_sidecar(path: Path, seal: BuildFieldSeal) -> PublicTargetView:
    sidecar = _read_json(path, f"BUILD sidecar {seal.target_id}")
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
        or not all(
            isinstance(value, int) and not isinstance(value, bool)
            for value in schedule
        )
        or not isinstance(blocks, list)
        or len(blocks) != 1
        or not all(isinstance(value, str) for value in blocks)
        or not isinstance(nonce_hex, str)
    ):
        raise O1C117RunError("BUILD public sidecar boundary differs")
    try:
        public = PublicTargetView(
            counter_schedule=tuple(schedule),
            nonce=bytes.fromhex(nonce_hex),
            output_blocks=tuple(bytes.fromhex(value) for value in blocks),
            rounds=20,
        )
        public.validate()
    except (TypeError, ValueError) as exc:
        raise O1C117RunError("BUILD public sidecar encoding differs") from exc
    if (
        public.digest() != seal.public_view_sha256
        or sidecar.get("public_view_sha256") != public.digest()
        or pool.get("public_view_sha256") != public.digest()
    ):
        raise O1C117RunError("BUILD public digest differs")
    return public


def _expected_field_seals() -> list[dict[str, object]]:
    return [
        {
            "index": seal.index,
            "target_id": seal.target_id,
            "path": str(seal.relative_path),
            "bytes": seal.byte_count,
            "sha256": seal.sha256,
            "factor_count": seal.factor_count,
            "source_sha256": seal.source_sha256,
            "truth_key_sha256": seal.truth_key_sha256,
            "public_view_sha256": seal.public_view_sha256,
            "instance_sha256": INSTANCE_SHA256[seal.index],
        }
        for seal in BUILD_FIELD_SEALS
    ]


def load_config(path: str | Path) -> dict[str, object]:
    """Validate the exact BUILD-only config without opening any key label."""

    root = lab_root().resolve(strict=True)
    try:
        config_path = Path(path).resolve(strict=True)
    except OSError as exc:
        raise O1C117RunError("config is unavailable") from exc
    if not config_path.is_relative_to(root):
        raise O1C117RunError("config escapes lab root")
    config = dict(_read_json(config_path, "config"))
    source = _json_object(config.get("source"), "source")
    expected = _json_object(source.get("expected_sha256"), "expected_sha256")
    corpus = _json_object(config.get("corpus"), "corpus")
    sensor = _json_object(config.get("sensor"), "sensor")
    mechanism = _json_object(config.get("mechanism"), "mechanism")
    reader = _json_object(config.get("reader"), "reader")
    controls = _json_object(config.get("controls"), "controls")
    success = _json_object(config.get("success"), "success")
    budgets = _json_object(config.get("budgets"), "budgets")
    output = _json_object(config.get("output"), "output")
    if (
        config.get("schema") != CONFIG_SCHEMA
        or config.get("attempt_id") != ATTEMPT_ID
        or config.get("slug") != SLUG
        or config.get("claim_level") != "BUILD_ONLY_CHRONOLOGY_REPRESENTATION"
        or corpus.get("seed") != BUILD_SEED
        or corpus.get("split") != BUILD_SPLIT
        or corpus.get("indices") != list(BUILD_INDICES)
        or corpus.get("fresh_targets") != 0
        or corpus.get("development_targets") != 0
        or corpus.get("sidecars") != [str(path) for path in SIDECAR_RELATIVE]
        or corpus.get("sidecar_sha256") != list(SIDECAR_SHA256)
        or corpus.get("field_seals") != _expected_field_seals()
        or sensor.get("conflict_horizon") != CONFLICT_HORIZON
        or sensor.get("seed") != SENSOR_SEED
        or sensor.get("field_capacity") != FIELD_CAPACITY
        or sensor.get("first_bit") != 0
        or sensor.get("last_bit") != 255
        or sensor.get("native_probe_branches") != 2048
        or sensor.get("requested_conflicts") != 32768
        or sensor.get("cadical_header_sha256") != CADICAL_HEADER_SHA256
        or sensor.get("cadical_library_sha256") != CADICAL_LIBRARY_SHA256
        or mechanism.get("semantic_basis_sha256") != SEMANTIC_BASIS_SHA256
        or mechanism.get("views") != ["local", "lineage"]
        or mechanism.get("poles") != list(POLES)
        or mechanism.get("feature_order") != list(FEATURE_ORDER)
        or mechanism.get("feature_count") != FEATURE_COUNT
        or mechanism.get("carrier_bytes") != CARRIER_BYTES
        or mechanism.get("readout_bytes") != READOUT_BYTES
        or mechanism.get("o1c114_backbone_bytes") != O1C114_BACKBONE_BYTES
        or mechanism.get("composed_deployment_bytes") != COMPOSED_DEPLOYMENT_BYTES
        or reader.get("base_l2") != BASE_L2
        or reader.get("response_features") != FEATURE_COUNT
        or reader.get("alpha_minimum") != 0.0
        or reader.get("alpha_maximum") != 2.0
        or reader.get("alpha_points") != len(ALPHA_GRID)
        or reader.get("offset_ridge")
        != "scale2=sum(X*X)/8;standardized-l2=1;no-bias"
        or reader.get("nested_target_loo") is not True
        or controls.get("arms") != list(ARM_NAMES)
        or controls.get("inventory_rule")
        != "sort(local_digest,lineage_digest,occurrence_digest)-within-branch"
        or controls.get("coordinate_rotation") != 1
        or success.get("minimum_identity_nll_improvement") != 0.002
        or success.get("minimum_control_nll_margin") != 0.001
        or success.get("minimum_positive_folds") != 3
        or success.get("minimum_nonzero_alpha_folds") != 3
        or success.get("minimum_active_correct") != 305
        or success.get("required_active_count") != 491
        or output.get("authoritative_result") != str(RESULT_RELATIVE)
        or budgets.get("maximum_wall_seconds") != 180
        or budgets.get("maximum_peak_rss_bytes") != 536_870_912
        or budgets.get("maximum_persistent_artifact_bytes") != 536_870_912
        or budgets.get("maximum_native_target_processes") != 4
        or budgets.get("maximum_native_probe_branches") != 2048
        or budgets.get("maximum_page_burns") != 0
        or budgets.get("maximum_fresh_targets") != 0
        or budgets.get("maximum_development_label_reads") != 0
        or budgets.get("maximum_sibling_reads") != 0
        or budgets.get("maximum_sibling_writes") != 0
        or budgets.get("maximum_gpu_calls") != 0
        or budgets.get("maximum_mps_calls") != 0
    ):
        raise O1C117RunError("frozen O1C-0117 config differs")

    required_sources = {
        "template": TEMPLATE_RELATIVE,
        "semantic_map": SEMANTIC_MAP_RELATIVE,
        "sensor_source": SENSOR_SOURCE_RELATIVE,
        "tracer_header": TRACER_HEADER_RELATIVE,
        "cadical_sensor": Path("src/o1_crypto_lab/cadical_sensor.py"),
        "chronology_core": Path("src/o1_crypto_lab/o1c117_chronological_rup.py"),
        "residual_core": Path("src/o1_crypto_lab/o1c117_chronology_residual.py"),
        "runner": Path("src/o1_crypto_lab/o1c117_chronological_rup_run.py"),
        "parent_criticality": Path("src/o1_crypto_lab/proof_parent_criticality.py"),
        "o1c114_reader": Path(
            "src/o1_crypto_lab/o1c114_parent_criticality_local_reader.py"
        ),
        "design": DESIGN_RELATIVE,
    }
    for name, relative in required_sources.items():
        if source.get(name) != str(relative):
            raise O1C117RunError(f"source path differs for {name}")
        resolved = _relative_path(root, source.get(name), f"source.{name}")
        digest = expected.get(name)
        if not isinstance(digest, str) or _sha256_file(resolved) != digest:
            raise O1C117RunError(f"source hash differs for {name}")
    for relative, digest in zip(SIDECAR_RELATIVE, SIDECAR_SHA256, strict=True):
        sidecar = (root / relative).resolve(strict=True)
        if not sidecar.is_relative_to(root) or _sha256_file(sidecar) != digest:
            raise O1C117RunError("BUILD sidecar seal differs")
    config["_config_path"] = str(config_path)
    config["_config_sha256"] = _sha256_file(config_path)
    return config


def _feature_bytes(array: np.ndarray) -> bytes:
    if (
        not isinstance(array, np.ndarray)
        or array.dtype != np.float64
        or array.shape != (256, FEATURE_COUNT)
        or not np.all(np.isfinite(array))
    ):
        raise O1C117RunError("chronology feature matrix differs")
    return array.astype("<f8", copy=False).tobytes(order="C")


def _accumulate_native_record(
    totals: dict[str, int], pair: tuple[ProbeRecord, ProbeRecord]
) -> None:
    for raw in pair:
        record = raw
        resources = getattr(record, "resources", None)
        stats = getattr(record, "stats", None)
        events = getattr(record, "events", None)
        if (
            not isinstance(resources, Mapping)
            or not isinstance(stats, Mapping)
            or not isinstance(events, tuple)
        ):
            raise O1C117RunError("native record accounting differs")
        totals["probe_records"] += 1
        totals["proof_events"] += len(events)
        totals["nonconclusion_events"] += sum(
            not bool(getattr(event, "conclusion_phase", True)) for event in events
        )
        totals["actual_conflicts"] += _int_value(
            stats.get("conflicts"), "native stats.conflicts"
        )
        totals["actual_decisions"] += _int_value(
            stats.get("decisions"), "native stats.decisions"
        )
        totals["actual_propagations"] += _int_value(
            stats.get("propagations"), "native stats.propagations"
        )
        totals["actual_ticks"] += _int_value(
            stats.get("ticks"), "native stats.ticks"
        )
        totals["solver_cpu_microseconds"] += _int_value(
            resources.get("solver_cpu_microseconds"),
            "native resources.solver_cpu_microseconds",
        )
        totals["solver_wall_microseconds"] += _int_value(
            resources.get("solver_wall_microseconds"),
            "native resources.solver_wall_microseconds",
        )
        totals["solver_peak_rss_bytes"] = max(
            totals["solver_peak_rss_bytes"],
            _int_value(
                resources.get("solver_peak_rss_bytes"),
                "native resources.solver_peak_rss_bytes",
            ),
        )


def _freeze_label_free_targets(
    root: Path,
    run_dir: Path,
    template: Path,
    semantic_map: Path,
    *,
    config_sha256: str,
    git_commit: str,
    source_seals: Mapping[str, object],
) -> tuple[
    tuple[LabelFreeTarget, ...],
    dict[str, object],
    dict[str, int],
    dict[str, object],
]:
    """Regenerate all four public streams before opening a BUILD key label."""

    totals = {
        "target_processes": 0,
        "probe_records": 0,
        "probe_branches": 0,
        "requested_conflicts": 0,
        "actual_conflicts": 0,
        "actual_decisions": 0,
        "actual_propagations": 0,
        "actual_ticks": 0,
        "proof_events": 0,
        "nonconclusion_events": 0,
        "baseline_events": 0,
        "solver_cpu_microseconds": 0,
        "solver_wall_microseconds": 0,
        "solver_peak_rss_bytes": 0,
    }
    targets: list[LabelFreeTarget] = []
    records: list[dict[str, object]] = []
    (run_dir / "ledgers").mkdir(parents=False, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="o1c117-") as temporary:
        workspace = Path(temporary)
        sensor_build = build_native_sensor(
            source=root / SENSOR_SOURCE_RELATIVE,
            tracer_header=root / TRACER_HEADER_RELATIVE,
            cadical_include="/opt/homebrew/opt/cadical/include",
            cadical_library="/opt/homebrew/opt/cadical/lib/libcadical.a",
            output=workspace / "cadical-pair-sensor",
            expected_cadical_header_sha256=CADICAL_HEADER_SHA256,
            expected_cadical_library_sha256=CADICAL_LIBRARY_SHA256,
        )
        build_description = sensor_build.describe()
        if (
            build_description.get("source_sha256")
            != source_seals.get("sensor_source")
            or build_description.get("tracer_header_sha256")
            != source_seals.get("tracer_header")
        ):
            raise O1C117RunError("native build source seal differs")

        for seal, sidecar_relative, expected_instance in zip(
            BUILD_FIELD_SEALS,
            SIDECAR_RELATIVE,
            INSTANCE_SHA256,
            strict=True,
        ):
            public = _public_from_sidecar(root / sidecar_relative, seal)
            cnf = workspace / f"{seal.target_id}.cnf"
            instance = write_full256_instance(
                template,
                semantic_map,
                cnf,
                counter=public.counter_schedule[0],
                nonce=public.nonce,
                output=public.output_blocks[0],
            )
            if (
                instance.instance_sha256 != expected_instance
                or instance.key_unit_clause_count != 0
                or instance.assumption_unit_clause_count != 0
                or instance.public_unit_clause_count != 640
                or instance.variable_count != 32_128
                or instance.clause_count != 188_010
            ):
                raise O1C117RunError("public full-256 instance seal differs")
            originals = OriginalClauseTable.load(cnf)
            provenance = ClauseProvenanceIndex.load(cnf, semantic_map)
            stream = iter_native_probe_records(
                executable=sensor_build.executable,
                cnf_path=cnf,
                first_bit=0,
                last_bit=255,
                conflict_limit=CONFLICT_HORIZON,
                seed=SENSOR_SEED,
                timeout_seconds=120.0,
            )
            header, pairs = paired_records(iter(stream))
            if (
                header.variables != 32_128
                or header.original_clause_count != 188_010
                or header.first_bit != 0
                or header.last_bit != 255
                or header.conflict_horizon != CONFLICT_HORIZON
                or header.seed != SENSOR_SEED
                or header.branch_isolation != "single-threaded-posix-fork-cow"
                or originals.cnf_sha256 != expected_instance
                or provenance.cnf_sha256 != expected_instance
            ):
                pairs.close()
                raise O1C117RunError("native stream header or CNF binding differs")

            ledger_relative = Path("ledgers") / f"{seal.target_id}.rupstream"
            offsets_relative = Path("ledgers") / f"{seal.target_id}.offsets.u64le"
            ledger_path = run_dir / ledger_relative
            offsets_path = run_dir / offsets_relative
            with (
                closing(pairs),
                ledger_path.open("xb") as ledger_handle,
                offsets_path.open("xb") as offsets_handle,
            ):
                writer = FramedLedgerWriter(ledger_handle, offsets_handle)
                observer = ChronologicalRUPObserver(
                    baseline_events=header.baseline_events,
                    originals=originals,
                    provenance=provenance,
                    conflict_horizon=CONFLICT_HORIZON,
                    ledger_writer=writer,
                    ledger_identity=LedgerIdentity(
                        target_id=seal.target_id,
                        public_id=public.digest(),
                        cnf_id=instance.instance_sha256,
                    ),
                )

                def accounted_pairs() -> Iterator[tuple[ProbeRecord, ProbeRecord]]:
                    for pair in pairs:
                        _accumulate_native_record(totals, pair)
                        yield pair

                field = extract_parent_criticality_field(
                    observe_pairs(accounted_pairs(), observer),
                    baseline_events=header.baseline_events,
                    originals=originals,
                    conflict_horizon=CONFLICT_HORIZON,
                    capacity=FIELD_CAPACITY,
                )
                observed = observer.finalize()
                writer.flush()
                ledger_handle.flush()
                offsets_handle.flush()
                os.fsync(ledger_handle.fileno())
                os.fsync(offsets_handle.fileno())

            field_payload = field.to_bytes()
            archived_payload = _read_regular(
                (root / seal.relative_path).resolve(strict=True),
                f"archived field {seal.target_id}",
            )
            if field_payload != archived_payload:
                raise O1C117RunError(
                    "regenerated O1C-0043 field is not byte-identical"
                )
            sealed_field = parse_sealed_build_field(seal.index, field_payload)
            local = extract_local_features(sealed_field)
            primary = observed.primary_features
            inventory = observed.inventory_features
            rotated = observed.coordinate_control_features
            if (
                observed.pair_count != 256
                or observer.observed_pair_count != 256
                or observed.branch_swap_max_abs_error > 2e-14
                or not np.array_equal(
                    observed.primary.branch_swapped().features(), -primary
                )
                or writer.frame_count != observed.ledger_frame_count
                or writer.byte_count != ledger_path.stat().st_size
                or offsets_path.stat().st_size != writer.frame_count * 8
            ):
                raise O1C117RunError("chronological observer sentinel differs")

            field_relative = Path("fields") / f"{seal.target_id}.bin"
            local_relative = (
                Path("features") / f"{seal.target_id}-o1c114-local.f64le"
            )
            active_relative = Path("features") / f"{seal.target_id}-active.u8"
            feature_paths = {
                "primary": Path("features") / f"{seal.target_id}-primary.f64le",
                "inventory": Path("features")
                / f"{seal.target_id}-inventory.f64le",
                "coordinate_rotated": Path("features")
                / f"{seal.target_id}-coordinate-rotated.f64le",
            }
            carrier_paths = {
                "primary": Path("states") / f"{seal.target_id}-primary.o1crup",
                "inventory": Path("states") / f"{seal.target_id}-inventory.o1crup",
            }
            feature_arrays = {
                "primary": primary,
                "inventory": inventory,
                "coordinate_rotated": rotated,
            }
            carrier_values = {
                "primary": observed.primary,
                "inventory": observed.inventory,
            }
            feature_records: dict[str, object] = {}
            for name, relative in feature_paths.items():
                payload = _feature_bytes(feature_arrays[name])
                feature_records[name] = {
                    "path": str(relative),
                    "bytes": len(payload),
                    "sha256": _write_bytes(run_dir / relative, payload),
                }
            carrier_records: dict[str, object] = {}
            for name, relative in carrier_paths.items():
                payload = carrier_values[name].to_bytes()
                if (
                    len(payload) != CARRIER_BYTES
                    or ChronologicalRUPCarrier.from_bytes(payload).to_bytes()
                    != payload
                ):
                    raise O1C117RunError("chronological carrier round trip differs")
                carrier_records[name] = {
                    "path": str(relative),
                    "bytes": len(payload),
                    "sha256": _write_bytes(run_dir / relative, payload),
                }
            local_payload = local.normalized.astype("<f8", copy=False).tobytes(
                order="C"
            )
            active_payload = local.active.astype(np.uint8).tobytes(order="C")
            record = {
                "target_index": seal.index,
                "target_id": seal.target_id,
                "public_sha256": public.digest(),
                "instance_sha256": instance.instance_sha256,
                "field_path": str(field_relative),
                "field_bytes": len(field_payload),
                "field_sha256": _write_bytes(run_dir / field_relative, field_payload),
                "field_exactly_reproduced": True,
                "field_factor_count": len(sealed_field.factors),
                "field_metrics": dict(field.metrics),
                "local_feature_path": str(local_relative),
                "local_feature_sha256": _write_bytes(
                    run_dir / local_relative, local_payload
                ),
                "active_path": str(active_relative),
                "active_sha256": _write_bytes(
                    run_dir / active_relative, active_payload
                ),
                "active_coordinates": int(np.sum(local.active)),
                "native_header": {
                    "cadical_version": header.cadical_version,
                    "variables": header.variables,
                    "original_clause_count": header.original_clause_count,
                    "first_bit": header.first_bit,
                    "last_bit": header.last_bit,
                    "conflict_horizon": header.conflict_horizon,
                    "seed": header.seed,
                    "branch_isolation": header.branch_isolation,
                    "baseline_snapshot": header.baseline_snapshot.describe(),
                    "baseline_event_count": len(header.baseline_events),
                },
                "provenance": provenance.describe(),
                "ledger": {
                    "path": str(ledger_relative),
                    "bytes": ledger_path.stat().st_size,
                    "sha256": _sha256_file(ledger_path),
                    "offset_path": str(offsets_relative),
                    "offset_bytes": offsets_path.stat().st_size,
                    "offset_sha256": _sha256_file(offsets_path),
                    "frame_count": writer.frame_count,
                    "lossless_raw_event_frames": True,
                },
                "event_counts_by_branch_coordinate": observed.primary.counts.astype(
                    "<u4", copy=False
                ).tolist(),
                "branch_swap_max_abs_error": observed.branch_swap_max_abs_error,
                "features": feature_records,
                "carriers": carrier_records,
            }
            records.append(record)
            targets.append(
                LabelFreeTarget(
                    seal=seal,
                    public=public,
                    local=local,
                    primary=primary,
                    inventory=inventory,
                    coordinate_rotated=rotated,
                    primary_carrier=observed.primary,
                    inventory_carrier=observed.inventory,
                )
            )
            totals["target_processes"] += 1
            totals["probe_branches"] += 512
            totals["requested_conflicts"] += 512 * CONFLICT_HORIZON
            totals["baseline_events"] += len(header.baseline_events)

    if (
        tuple(target.seal.index for target in targets) != BUILD_INDICES
        or totals["target_processes"] != 4
        or totals["probe_records"] != 2_048
        or totals["probe_branches"] != 2_048
        or totals["requested_conflicts"] != 32_768
    ):
        raise O1C117RunError("label-free target coverage differs")
    freeze = {
        "schema": FEATURE_FREEZE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "phase": "ALL_PUBLIC_STREAMS_FIELDS_LEDGERS_CARRIERS_FEATURES_DURABLE_BEFORE_BUILD_LABELS",
        "config_sha256": config_sha256,
        "git_commit": git_commit,
        "source_expected_sha256": dict(source_seals),
        "semantic_basis_sha256": SEMANTIC_BASIS_SHA256,
        "labels_materialized": 0,
        "target_key_inputs_to_probe": 0,
        "target_trace_inputs": 0,
        "development_label_reads": 0,
        "fresh_targets": 0,
        "page_burns": 0,
        "native_sensor_build": build_description,
        "native_accounting": totals,
        "targets": records,
    }
    _write_json(run_dir / "feature-freeze.json", freeze)
    for directory in ("fields", "features", "states", "ledgers"):
        _fsync_dir(run_dir / directory)
    _fsync_dir(run_dir)
    return tuple(targets), freeze, totals, build_description


def _materialize_build_labels(
    targets: Sequence[LabelFreeTarget],
) -> tuple[np.ndarray, ...]:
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
            raise O1C117RunError("late BUILD label seal differs")
        value = key_bits(known._key).astype(np.float64)  # noqa: SLF001
        value.setflags(write=False)
        labels.append(value)
    return tuple(labels)


def _arm_matrix(target: LabelFreeTarget, arm: str) -> np.ndarray:
    if arm == "primary":
        return target.primary
    if arm == "inventory":
        return target.inventory
    if arm == "coordinate_rotated":
        return target.coordinate_rotated
    raise O1C117RunError("chronology arm differs")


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
            offset_relative = (
                Path("inner") / f"{arm}-holdout-{held_out}-offset.f64le"
            )
            folds.append(
                {
                    "held_out_index": held_out,
                    "inner_target_indices": list(inner.target_indices),
                    "inner_training_indices": [
                        list(value) for value in inner.training_indices
                    ],
                    "regularizations": list(inner.regularizations),
                    "raw_path": str(raw_relative),
                    "raw_sha256": _write_bytes(
                        run_dir / raw_relative,
                        inner.raw_predictions.astype("<f8", copy=False).tobytes(),
                    ),
                    "offset_path": str(offset_relative),
                    "offset_sha256": _write_bytes(
                        run_dir / offset_relative,
                        inner.offsets.astype("<f8", copy=False).tobytes(),
                    ),
                }
            )
        arm_records[arm] = folds
    freeze = {
        "schema": INNER_FREEZE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "phase": "ALL_INNER_OOF_PREDICTIONS_DURABLE_BEFORE_ALPHA_SELECTION",
        "alpha_grid": {
            "minimum": ALPHA_GRID[0],
            "maximum": ALPHA_GRID[-1],
            "points": len(ALPHA_GRID),
        },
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
        "compression_bits": 256 * (math.log(2.0) - nll) / math.log(2.0),
        "base_compression_bits": 256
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
            prediction = finish_outer_fold(corpus, held_out, inner[(arm, held_out)])
            arm_predictions.append(prediction)
            logit_relative = (
                Path("predictions") / f"{arm}-holdout-{held_out}-logits.f64le"
            )
            base_relative = (
                Path("readouts") / f"{arm}-holdout-{held_out}-base.f64le"
            )
            residual_relative = (
                Path("readouts") / f"{arm}-holdout-{held_out}-residual.f64le"
            )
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
            np.mean([_float_value(fold["nll"], "fold.nll") for fold in folds])
        )
        mean_base_nll = float(
            np.mean(
                [_float_value(fold["base_nll"], "fold.base_nll") for fold in folds]
            )
        )
        active_count = sum(
            _int_value(fold["active_count"], "fold.active_count") for fold in folds
        )
        active_correct = sum(
            _int_value(fold["active_correct"], "fold.active_correct")
            for fold in folds
        )
        summaries[arm] = {
            "folds": folds,
            "mean_nll": mean_nll,
            "mean_base_nll": mean_base_nll,
            "identity_improvement": mean_base_nll - mean_nll,
            "active_count": active_count,
            "active_correct": active_correct,
            "active_accuracy": active_correct / active_count,
            "base_active_correct": sum(
                _int_value(fold["base_active_correct"], "fold.base_active_correct")
                for fold in folds
            ),
            "compression_bits": 256
            * len(folds)
            * (math.log(2.0) - mean_nll)
            / math.log(2.0),
            "base_compression_bits": 256
            * len(folds)
            * (math.log(2.0) - mean_base_nll)
            / math.log(2.0),
            "deterministic_correct": sum(
                _int_value(fold["deterministic_correct"], "fold.deterministic_correct")
                for fold in folds
            ),
            "mean_brier": float(
                np.mean([_float_value(fold["brier"], "fold.brier") for fold in folds])
            ),
            "alphas": [_float_value(fold["alpha"], "fold.alpha") for fold in folds],
        }
        predictions[arm] = tuple(arm_predictions)
    _fsync_dir(run_dir / "predictions")
    _fsync_dir(run_dir / "readouts")
    _fsync_dir(run_dir)
    return summaries, predictions


def _decision(
    arms: Mapping[str, object], config: Mapping[str, object]
) -> dict[str, object]:
    success = _json_object(config.get("success"), "success")
    primary = _json_object(arms.get("primary"), "primary")
    primary_folds = cast(list[Mapping[str, object]], primary.get("folds"))
    identity_improvement = _float_value(
        primary.get("identity_improvement"), "primary.identity_improvement"
    )
    identity_positive_folds = sum(
        _float_value(fold.get("identity_improvement"), "fold.identity_improvement")
        > 0.0
        for fold in primary_folds
    )
    nonzero_alpha_folds = sum(
        _float_value(fold.get("alpha"), "fold.alpha") > 0.0
        for fold in primary_folds
    )
    primary_mean = _float_value(primary.get("mean_nll"), "primary.mean_nll")
    control_margins: dict[str, float] = {}
    control_positive_folds: dict[str, int] = {}
    control_improvements: dict[str, float] = {}
    for name in ("inventory", "coordinate_rotated"):
        control = _json_object(arms.get(name), name)
        control_folds = cast(list[Mapping[str, object]], control.get("folds"))
        control_margins[name] = (
            _float_value(control.get("mean_nll"), f"{name}.mean_nll") - primary_mean
        )
        control_positive_folds[name] = sum(
            _float_value(control_fold.get("nll"), "control_fold.nll")
            - _float_value(primary_fold.get("nll"), "primary_fold.nll")
            > 0.0
            for primary_fold, control_fold in zip(
                primary_folds, control_folds, strict=True
            )
        )
        control_improvements[name] = _float_value(
            control.get("identity_improvement"), f"{name}.identity_improvement"
        )
    checks = {
        "identity_nll_improvement": identity_improvement
        >= _float_value(
            success.get("minimum_identity_nll_improvement"),
            "minimum_identity_nll_improvement",
        ),
        "identity_positive_folds": identity_positive_folds
        >= _int_value(success.get("minimum_positive_folds"), "minimum_positive_folds"),
        "nonzero_alpha_folds": nonzero_alpha_folds
        >= _int_value(
            success.get("minimum_nonzero_alpha_folds"),
            "minimum_nonzero_alpha_folds",
        ),
        "active_correct": _int_value(primary.get("active_correct"), "active_correct")
        >= _int_value(success.get("minimum_active_correct"), "minimum_active_correct"),
        "active_count_exact": _int_value(primary.get("active_count"), "active_count")
        == _int_value(success.get("required_active_count"), "required_active_count"),
        "all_control_nll_margins": all(
            margin
            >= _float_value(
                success.get("minimum_control_nll_margin"),
                "minimum_control_nll_margin",
            )
            for margin in control_margins.values()
        ),
        "all_control_positive_folds": all(
            count
            >= _int_value(
                success.get("minimum_positive_folds"), "minimum_positive_folds"
            )
            for count in control_positive_folds.values()
        ),
    }
    passed = all(checks.values())
    chronology_directed = bool(
        identity_improvement > 0.0
        and identity_positive_folds >= 2
        and all(margin > 0.0 for margin in control_margins.values())
    )
    any_response = max(
        (identity_improvement, *control_improvements.values())
    ) > 0.0
    classification = (
        "PASS"
        if passed
        else "CHRONOLOGY_BREADCRUMB"
        if chronology_directed
        else "RESPONSE_WITHOUT_ORDER"
        if any_response
        else "NO_TRANSFER"
    )
    return {
        "passed": passed,
        "classification": classification,
        "checks": checks,
        "identity_improvement": identity_improvement,
        "identity_positive_folds": identity_positive_folds,
        "nonzero_alpha_folds": nonzero_alpha_folds,
        "control_nll_margins": control_margins,
        "control_positive_folds": control_positive_folds,
        "control_identity_improvements": control_improvements,
        "chronology_directed_breadcrumb": chronology_directed,
        "next_action": (
            "Freeze the chronological operator for the next sealed target and connect proposals to the O1C-0113 exact verifier."
            if passed
            else "Preserve the directed chronological representation and test the cheapest predeclared phase/readout refinement."
            if chronology_directed
            else "Close raw chronology as unordered or null at this basis; preserve the lossless ledgers and derive the next operator directly from them without rerunning CaDiCaL."
        ),
    }


def _artifact_seals(run_dir: Path) -> dict[str, tuple[int, int, str]]:
    seals: dict[str, tuple[int, int, str]] = {}
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file() or path.name == "artifacts.sha256":
            continue
        relative = str(path.relative_to(run_dir))
        metadata = path.stat()
        seals[relative] = (
            metadata.st_size,
            metadata.st_mtime_ns,
            _sha256_file(path),
        )
    return seals


def _artifact_bytes(run_dir: Path) -> int:
    return sum(
        path.stat().st_size
        for path in run_dir.rglob("*")
        if path.is_file() and path.name != "artifacts.sha256"
    )


def _manifest(
    run_dir: Path,
    cached: Mapping[str, tuple[int, int, str]] | None = None,
) -> tuple[bytes, int]:
    lines: list[str] = []
    total = 0
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file() or path.name == "artifacts.sha256":
            continue
        relative = path.relative_to(run_dir)
        metadata = path.stat()
        byte_count = metadata.st_size
        total += byte_count
        cached_row = None if cached is None else cached.get(str(relative))
        digest = (
            cached_row[2]
            if cached_row is not None
            and cached_row[:2] == (byte_count, metadata.st_mtime_ns)
            else _sha256_file(path)
        )
        lines.append(f"{digest}  {relative}\n")
    return "".join(lines).encode("ascii"), total


def run(config_path: str | Path) -> Path:
    """Execute exactly one formal BUILD-only O1C-0117 run."""

    root = lab_root().resolve(strict=True)
    config = load_config(config_path)
    commit, dirty = _git_state(root)
    if dirty:
        raise O1C117RunError("source freeze must be committed and clean")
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
        template = (root / TEMPLATE_RELATIVE).resolve(strict=True)
        semantic_map = (root / SEMANTIC_MAP_RELATIVE).resolve(strict=True)
        targets, feature_freeze, native, sensor_build = _freeze_label_free_targets(
            root,
            run_dir,
            template,
            semantic_map,
            config_sha256=cast(str, config["_config_sha256"]),
            git_commit=commit,
            source_seals=source_seals,
        )
        feature_freeze_sha256 = _sha256_file(run_dir / "feature-freeze.json")

        # First target-key access: all attacker-visible streams, exact O1C-0043
        # reproductions, ledgers, carriers and feature matrices are already durable.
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

        sentinel_prediction = predictions["primary"][0]
        sentinel = targets[0]
        readout = ChronologicalRUPReadout(
            tuple(float(value) for value in sentinel_prediction.effective_weights)
        )
        factual_residual = sentinel.primary @ sentinel_prediction.effective_weights
        swapped_residual = (
            sentinel.primary_carrier.branch_swapped().features()
            @ sentinel_prediction.effective_weights
        )
        swap_error = float(np.max(np.abs(factual_residual + swapped_residual)))
        branch_swap_readout = {
            "target_index": 0,
            "holdout_fold": 0,
            "alpha": sentinel_prediction.alpha,
            "effective_readout_sha256": _sha256(readout.to_bytes()),
            "maximum_negation_error": swap_error,
            "tolerance": 2e-14,
            "passed": swap_error <= 2e-14,
        }
        if not branch_swap_readout["passed"]:
            raise O1C117RunError("post-fit branch-swap readout is not odd")

        # Hash every already-durable large artifact once before stopping the
        # resource clock.  The final manifest reuses these exact byte seals and
        # hashes only the subsequently written small metadata files.
        prehashed_artifacts = _artifact_seals(run_dir)
        wall_seconds = time.perf_counter() - start_wall
        cpu_seconds = time.process_time() - start_cpu
        budgets = _json_object(config.get("budgets"), "budgets")
        parent_peak_rss_bytes = _peak_rss_bytes()
        aggregate_peak_rss_bytes = max(
            parent_peak_rss_bytes, native["solver_peak_rss_bytes"]
        )
        resource_record: dict[str, object] = {
            "wall_seconds": wall_seconds,
            "wall_scope": (
                "through-large-artifact-hashing; excludes final small-metadata "
                "manifest render and authoritative hard-link publication"
            ),
            "cpu_seconds": cpu_seconds,
            "peak_rss_bytes": aggregate_peak_rss_bytes,
            "python_parent_peak_rss_bytes": parent_peak_rss_bytes,
            "native_target_processes": native["target_processes"],
            "native_probe_branches": native["probe_branches"],
            "requested_conflicts": native["requested_conflicts"],
            "actual_conflicts": native["actual_conflicts"],
            "actual_decisions": native["actual_decisions"],
            "actual_propagations": native["actual_propagations"],
            "actual_ticks": native["actual_ticks"],
            "native_solver_cpu_microseconds": native["solver_cpu_microseconds"],
            "native_solver_wall_microseconds": native["solver_wall_microseconds"],
            "native_solver_peak_rss_bytes": native["solver_peak_rss_bytes"],
            "alpha_bit_evaluations": len(ARM_NAMES)
            * len(BUILD_INDICES)
            * len(ALPHA_GRID)
            * 3
            * 256,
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
            <= _int_value(budgets.get("maximum_wall_seconds"), "maximum_wall_seconds")
            and _int_value(resource_record["peak_rss_bytes"], "peak_rss_bytes")
            <= _int_value(
                budgets.get("maximum_peak_rss_bytes"), "maximum_peak_rss_bytes"
            )
            and native["target_processes"]
            <= _int_value(
                budgets.get("maximum_native_target_processes"),
                "maximum_native_target_processes",
            )
            and native["probe_branches"]
            <= _int_value(
                budgets.get("maximum_native_probe_branches"),
                "maximum_native_probe_branches",
            )
        )
        mechanism_classification = decision.get("classification")
        if mechanism_classification not in (
            "PASS",
            "CHRONOLOGY_BREADCRUMB",
            "RESPONSE_WITHOUT_ORDER",
            "NO_TRANSFER",
        ):
            raise O1C117RunError("mechanism classification differs")
        classification = (
            cast(str, mechanism_classification)
            if bool(resource_record["compliant"])
            else "RESOURCE"
        )
        scientific_classification = {
            "PASS": "BUILD_POSITIVE_CHRONOLOGICAL_RESIDUAL",
            "CHRONOLOGY_BREADCRUMB": "BUILD_DIRECTED_CHRONOLOGY_BREADCRUMB",
            "RESPONSE_WITHOUT_ORDER": "BUILD_RESPONSE_WITHOUT_CHRONOLOGICAL_ORDER",
            "NO_TRANSFER": "BUILD_NULL_CHRONOLOGY_IDENTITY_PRESERVED",
            "RESOURCE": "RESOURCE",
        }[classification]
        if classification == "RESOURCE":
            decision["passed"] = False
            decision["classification"] = "RESOURCE"
            decision["next_action"] = (
                "Repeat unchanged only after restoring the frozen resource envelope."
            )
        completed = datetime.now(UTC)
        result = {
            "schema": RESULT_SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "classification": classification,
            "scientific_classification": scientific_classification,
            "started_utc": started.isoformat(),
            "completed_utc": completed.isoformat(),
            "git_commit": commit,
            "config_sha256": config["_config_sha256"],
            "semantic_basis_sha256": SEMANTIC_BASIS_SHA256,
            "claim_boundary": {
                "build_only": True,
                "attacker_valid_key_recovery": False,
                "attacker_valid_recovered_bits": 0,
                "development_or_fresh_labels_read": False,
                "page23_unburned": True,
                "target_key_inputs_to_probe": 0,
                "target_trace_inputs": 0,
            },
            "state": {
                "label_free_carrier_bytes": CARRIER_BYTES,
                "residual_readout_bytes": RESIDUAL_STATE_BYTES,
                "o1c114_backbone_bytes": BASE_STATE_BYTES,
                "composed_deployment_bytes": COMPOSED_DEPLOYMENT_BYTES,
                "stream_length_dependent": False,
                "lossless_ledgers_deployment_state": False,
            },
            "feature_freeze_sha256": feature_freeze_sha256,
            "inner_freeze_sha256": inner_freeze_sha256,
            "feature_freeze": feature_freeze,
            "inner_freeze": inner_freeze,
            "native_sensor_build": sensor_build,
            "arms": arms,
            "decision": decision,
            "branch_swap_readout": branch_swap_readout,
            "resource": resource_record,
        }
        _write_json(run_dir / "result.json", result)
        _write_json(run_dir / "resource.json", resource_record)
        command = (
            "PYTHONPATH=src .venv/bin/python -m "
            "o1_crypto_lab.o1c117_chronological_rup_run --config "
            f"{Path(config_path)}\n"
        ).encode("utf-8")
        _write_bytes(run_dir / "command.txt", command)
        primary = _json_object(arms.get("primary"), "primary")
        run_markdown = (
            f"# {ATTEMPT_ID}\n\n"
            f"Classification: `{classification}`\n\n"
            "Primary mean NLL: "
            f"`{_float_value(primary.get('mean_nll'), 'primary.mean_nll'):.12f}`.\n\n"
            "O1C-0114 base mean NLL: "
            f"`{_float_value(primary.get('mean_base_nll'), 'base.mean_nll'):.12f}`.\n\n"
            "All four public H16 streams exactly reproduced their archived "
            "O1C-0043 fields before any BUILD key label was opened. Page 23 "
            "remained unburned; no DEVELOPMENT or fresh label was read.\n"
        ).encode("utf-8")
        _write_bytes(run_dir / "RUN.md", run_markdown)
        # The byte total is stored in two files that contribute to that total;
        # converge the decimal field before sealing the manifest.
        artifact_bytes = -1
        for _ in range(8):
            measured = _artifact_bytes(run_dir)
            if resource_record.get("persistent_artifact_bytes") == measured:
                artifact_bytes = measured
                break
            resource_record["persistent_artifact_bytes"] = measured
            result["resource"] = resource_record
            (run_dir / "resource.json").unlink()
            _write_json(run_dir / "resource.json", resource_record)
            (run_dir / "result.json").unlink()
            _write_json(run_dir / "result.json", result)
        if artifact_bytes < 0:
            raise O1C117RunError("persistent artifact byte total did not converge")
        if artifact_bytes > _int_value(
            budgets.get("maximum_persistent_artifact_bytes"),
            "maximum_persistent_artifact_bytes",
        ):
            raise O1C117RunError("persistent artifact budget exceeded")
        manifest, manifest_total = _manifest(
            run_dir, cached=prehashed_artifacts
        )
        if manifest_total != artifact_bytes:
            raise O1C117RunError("manifest artifact byte total differs")
        _write_bytes(run_dir / "artifacts.sha256", manifest)
        _fsync_dir(run_dir)

        result_path = root / RESULT_RELATIVE
        temporary = result_path.with_name(
            result_path.name + f".{os.getpid()}.tmp"
        )
        _write_bytes(temporary, _canonical_bytes(result))
        try:
            os.link(temporary, result_path)
        except FileExistsError as exc:
            raise O1C117RunError("canonical research result already exists") from exc
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
        _fsync_dir(result_path.parent)
        return run_dir
    except BaseException:
        incomplete = run_dir / "INCOMPLETE"
        if not incomplete.exists():
            try:
                _write_bytes(
                    incomplete,
                    b"Formal run aborted after run directory creation. Inspect durable phase files.\n",
                )
            except OSError:
                pass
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
    "O1C117RunError",
    "RESULT_SCHEMA",
    "SIDECAR_RELATIVE",
    "SIDECAR_SHA256",
    "lab_root",
    "load_config",
    "main",
    "run",
]
