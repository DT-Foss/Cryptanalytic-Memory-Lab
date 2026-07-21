"""Persistent Gray-code P8 stream over one public Full256 ChaCha20 target.

Unlike the completed isolated fork/COW screen, each arm keeps one incremental
CaDiCaL solver alive across all 256 assumption cells.  Globally valid learned
clauses therefore become the causal state passed from one wrong cell to the
next.  Only UNSAT removes a cell and every SAT model is independently checked.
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
from datetime import datetime
from pathlib import Path
from typing import Mapping

import numpy as np

from o1_crypto_lab.cadical_sensor import sha256_file
from o1_crypto_lab.full256_cnf import (
    verify_full256_instance,
    write_full256_instance,
)
from o1_crypto_lab.full256_proof_pool import make_deterministic_known_target
from o1_crypto_lab.living_inverse import PublicTargetView
from o1_crypto_lab.o1_relational_search import (
    build_native_guided_search,
    model_matches_public,
)

import frozen_score_p8_domain_screen as isolated


ATTEMPT_ID = "SCRATCH-P8-CAUSAL-STREAM-A"
SCHEMA = "o1-256-p8-causal-stream-screen-v1"
NATIVE_HEADER_SCHEMA = "o1-256-cadical-p8-causal-stream-header-v1"
NATIVE_CELL_SCHEMA = "o1-256-cadical-p8-causal-stream-cell-v1"
ROOT = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = ROOT / "scratch/cadical_o1_p8_causal_stream.cpp"
CONTRACT_PATH = ROOT / "research/NEXT_ACTIONS.md"
CONTRACT_BEGIN = b"<!-- P8-CAUSAL-STREAM-CONTRACT-BEGIN -->\n"
CONTRACT_END = b"<!-- P8-CAUSAL-STREAM-CONTRACT-END -->\n"
CONTRACT_SHA256 = "982edfa3b1481e44dc68b4e9a23fa85e365d2a4c7e19731a798a16754f12a5ff"
COORDINATES = (119, 121, 123, 124, 139, 164, 165, 166)
CONFLICT_LIMIT = 512
CELL_COUNT = 256
RESIDUAL_BITS = 248
MAXIMUM_WALL_SECONDS = 300.0
MAXIMUM_PEAK_RSS_BYTES = 536_870_912


class P8CausalStreamError(RuntimeError):
    """A frozen source, incremental transcript, or truth boundary differs."""


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _mapping(value: object, name: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise P8CausalStreamError(f"{name} is not an object")
    return value


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise P8CausalStreamError(f"{name} is not an integer")
    return value


def _contract_bytes() -> bytes:
    payload = CONTRACT_PATH.read_bytes()
    if payload.count(CONTRACT_BEGIN) != 1 or payload.count(CONTRACT_END) != 1:
        raise P8CausalStreamError("causal-stream contract markers differ")
    start = payload.index(CONTRACT_BEGIN) + len(CONTRACT_BEGIN)
    end = payload.index(CONTRACT_END, start)
    contract = payload[start:end]
    if not contract.startswith(b"### Frozen P8 causal-stream contract\n"):
        raise P8CausalStreamError("causal-stream contract body differs")
    return contract


def _peak_rss_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)


def _children_cpu_seconds() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return float(usage.ru_utime + usage.ru_stime)


def _gray_mask(ordinal: int) -> int:
    return ordinal ^ (ordinal >> 1)


def _parse_native_output(
    payload: str,
    *,
    mode: str,
    public: PublicTargetView,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    try:
        values = [json.loads(line) for line in payload.splitlines() if line]
    except json.JSONDecodeError as exc:
        raise P8CausalStreamError("native causal-stream output is not JSONL") from exc
    if len(values) != CELL_COUNT + 1 or not all(
        isinstance(value, dict) for value in values
    ):
        raise P8CausalStreamError("native causal-stream row count differs")
    header = values[0]
    if (
        header.get("schema") != NATIVE_HEADER_SCHEMA
        or header.get("mode") != mode
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != 32_128
        or header.get("coordinates") != list(COORDINATES)
        or header.get("conflict_limit") != CONFLICT_LIMIT
        or header.get("seed") != 0
        or header.get("cell_count") != CELL_COUNT
        or header.get("schedule") != "binary-reflected-gray"
        or header.get("learned_clause_lifecycle") != "retained-across-assumption-solves"
    ):
        raise P8CausalStreamError("native causal-stream header differs")

    metric_names = (
        "delta_conflicts",
        "delta_decisions",
        "delta_propagations",
        "cumulative_conflicts",
        "cumulative_decisions",
        "cumulative_propagations",
        "wall_microseconds",
        "peak_rss_bytes",
    )
    rows: list[dict[str, object]] = []
    previous_cumulative = {name: 0 for name in metric_names[3:6]}
    seen_masks: set[int] = set()
    for ordinal, raw in enumerate(values[1:]):
        row = dict(raw)
        mask = _gray_mask(ordinal)
        if (
            row.get("schema") != NATIVE_CELL_SCHEMA
            or row.get("ordinal") != ordinal
            or row.get("mask") != mask
            or row.get("status") not in (0, 10, 20)
        ):
            raise P8CausalStreamError(f"native causal-stream row {ordinal} differs")
        for name in metric_names:
            value = _integer(row.get(name), f"row[{ordinal}].{name}")
            if value < 0:
                raise P8CausalStreamError(f"row[{ordinal}].{name} is negative")
        for delta_name, cumulative_name in zip(
            metric_names[:3], metric_names[3:6], strict=True
        ):
            delta = _integer(row[delta_name], f"row[{ordinal}].{delta_name}")
            cumulative = _integer(
                row[cumulative_name], f"row[{ordinal}].{cumulative_name}"
            )
            previous = previous_cumulative[cumulative_name]
            if cumulative != previous + delta:
                raise P8CausalStreamError(
                    f"row[{ordinal}] cumulative {cumulative_name} differs"
                )
            previous_cumulative[cumulative_name] = cumulative
        if row["status"] == 0 and row["delta_conflicts"] < CONFLICT_LIMIT:
            raise P8CausalStreamError(
                f"UNKNOWN row {ordinal} stopped before requested conflict quantum"
            )
        model_hex = row.get("key_model_hex")
        if row["status"] == 10:
            if not isinstance(model_hex, str) or len(model_hex) != 64:
                raise P8CausalStreamError(f"SAT row {ordinal} lacks a key")
            try:
                model = bytes.fromhex(model_hex)
            except ValueError as exc:
                raise P8CausalStreamError(f"SAT row {ordinal} key differs") from exc
            if not model_matches_public(model, public):
                raise P8CausalStreamError(
                    f"SAT row {ordinal} fails independent public verification"
                )
        elif model_hex is not None:
            raise P8CausalStreamError(f"non-SAT row {ordinal} contains a key")
        if mask in seen_masks:
            raise P8CausalStreamError("Gray schedule repeated a cell")
        seen_masks.add(mask)
        rows.append(row)
    if seen_masks != set(range(CELL_COUNT)):
        raise P8CausalStreamError("Gray schedule does not cover all cells")
    return dict(header), rows


def _run_arm(
    *,
    executable: Path,
    cnf: Path,
    name: str,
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
        ",".join(str(value) for value in COORDINATES),
        "--conflict-limit",
        str(CONFLICT_LIMIT),
        "--seed",
        "0",
    ]
    if mode == "potential":
        if potential_path is None or decision_path is None:
            raise P8CausalStreamError("primary arm lacks frozen potential files")
        command.extend(
            [
                "--potential",
                str(potential_path),
                "--decision-variables",
                str(decision_path),
            ]
        )
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise P8CausalStreamError(f"native causal-stream {name} failed") from exc
    if completed.returncode != 0:
        detail = completed.stderr.strip() or "no native error detail"
        raise P8CausalStreamError(f"native causal-stream {name} failed: {detail}")
    if completed.stderr.strip():
        raise P8CausalStreamError(f"native causal-stream {name} emitted stderr")
    header, rows = _parse_native_output(completed.stdout, mode=mode, public=public)
    stable_rows = [
        {
            key: value
            for key, value in row.items()
            if key not in {"wall_microseconds", "peak_rss_bytes"}
        }
        for row in rows
    ]
    transcript_sha = hashlib.sha256(
        _canonical_bytes({"header": header, "rows": stable_rows})
    ).hexdigest()
    raw_transcript_sha = hashlib.sha256(
        _canonical_bytes({"header": header, "rows": rows})
    ).hexdigest()
    unsat_masks = [
        _integer(row["mask"], "row.mask") for row in rows if row["status"] == 20
    ]
    sat_models = [
        {
            "ordinal": _integer(row["ordinal"], "SAT row.ordinal"),
            "mask": _integer(row["mask"], "SAT row.mask"),
            "key_hex": row["key_model_hex"],
            "key_sha256": hashlib.sha256(
                bytes.fromhex(str(row["key_model_hex"]))
            ).hexdigest(),
        }
        for row in rows
        if row["status"] == 10
    ]
    survivor_count = CELL_COUNT - len(unsat_masks)
    if survivor_count <= 0:
        raise P8CausalStreamError(f"{name} removed every P8 cell")
    cell_statistics = {
        "mask_by_ordinal": [_integer(row["mask"], "row.mask") for row in rows],
        "status_by_ordinal": [_integer(row["status"], "row.status") for row in rows],
        "delta_conflicts": [
            _integer(row["delta_conflicts"], "row.delta_conflicts") for row in rows
        ],
        "delta_decisions": [
            _integer(row["delta_decisions"], "row.delta_decisions") for row in rows
        ],
        "delta_propagations": [
            _integer(row["delta_propagations"], "row.delta_propagations")
            for row in rows
        ],
        "cumulative_conflicts": [
            _integer(row["cumulative_conflicts"], "row.cumulative_conflicts")
            for row in rows
        ],
        "cumulative_decisions": [
            _integer(row["cumulative_decisions"], "row.cumulative_decisions")
            for row in rows
        ],
        "cumulative_propagations": [
            _integer(row["cumulative_propagations"], "row.cumulative_propagations")
            for row in rows
        ],
    }
    return {
        "name": name,
        "mode": mode,
        "native_header": header,
        "transcript_sha256": transcript_sha,
        "raw_transcript_sha256": raw_transcript_sha,
        "cell_statistics": cell_statistics,
        "unsat_masks": unsat_masks,
        "unsat_count": len(unsat_masks),
        "survivor_count": survivor_count,
        "ambient_remaining_domain_bits": RESIDUAL_BITS + math.log2(survivor_count),
        "verified_sat_models": sat_models,
        "sat_count": len(sat_models),
        "unknown_count": sum(row["status"] == 0 for row in rows),
        "total_conflicts": sum(
            _integer(row["delta_conflicts"], "row.delta_conflicts") for row in rows
        ),
        "total_decisions": sum(
            _integer(row["delta_decisions"], "row.delta_decisions") for row in rows
        ),
        "total_propagations": sum(
            _integer(row["delta_propagations"], "row.delta_propagations")
            for row in rows
        ),
        "native_wall_microseconds_sum": sum(
            _integer(row["wall_microseconds"], "row.wall_microseconds") for row in rows
        ),
        "maximum_native_peak_rss_bytes": max(
            _integer(row["peak_rss_bytes"], "row.peak_rss_bytes") for row in rows
        ),
    }


def _scientific_payload(result: Mapping[str, object]) -> dict[str, object]:
    top_excluded = {
        "recorded_at",
        "completed_at",
        "resources",
        "source",
        "reproducibility",
    }
    nested_excluded = {
        "raw_transcript_sha256",
        "native_wall_microseconds_sum",
        "maximum_native_peak_rss_bytes",
    }

    def strip(value: object) -> object:
        if isinstance(value, Mapping):
            return {
                key: strip(item)
                for key, item in value.items()
                if key not in nested_excluded
            }
        if isinstance(value, list):
            return [strip(item) for item in value]
        return value

    return {
        key: strip(value) for key, value in result.items() if key not in top_excluded
    }


def _stable_arm_payload(arm: Mapping[str, object]) -> dict[str, object]:
    dynamic = {
        "raw_transcript_sha256",
        "native_wall_microseconds_sum",
        "maximum_native_peak_rss_bytes",
    }
    return {key: value for key, value in arm.items() if key not in dynamic}


def _self_check() -> str:
    schedule = [_gray_mask(index) for index in range(CELL_COUNT)]
    if len(set(schedule)) != CELL_COUNT or set(schedule) != set(range(CELL_COUNT)):
        raise P8CausalStreamError("Gray self-check coverage differs")
    if any(
        (schedule[index] ^ schedule[index - 1]).bit_count() != 1
        for index in range(1, CELL_COUNT)
    ):
        raise P8CausalStreamError("Gray self-check adjacency differs")
    return hashlib.sha256(_canonical_bytes(schedule)).hexdigest()


def run() -> dict[str, object]:
    contract = _contract_bytes()
    if hashlib.sha256(contract).hexdigest() != CONTRACT_SHA256:
        raise P8CausalStreamError("causal-stream contract hash differs")
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started = time.perf_counter()
    cpu_started = time.process_time()
    child_cpu_started = _children_cpu_seconds()
    freeze, fields, publics, template, semantic_map = isolated._load_sources()
    coordinates, support = isolated._selected_coordinates(fields)
    if coordinates != COORDINATES:
        raise P8CausalStreamError("retained P8 coordinates differ")
    if not NATIVE_SOURCE.is_file():
        raise P8CausalStreamError("causal-stream native source is absent")
    reader = np.asarray(freeze.get("reader_l2"), dtype=np.float64)
    potentials, calibration, potential_fields = isolated._calibrated_potentials(
        target_index=0,
        natural=fields[0],
        public=publics[0],
        semantic_map=semantic_map,
        freeze=freeze,
        reader=reader,
        all_arms=False,
    )
    public = publics[0]
    build_rows = freeze.get("build_targets")
    if not isinstance(build_rows, list) or len(build_rows) != 4:
        raise P8CausalStreamError("O1C-0043 BUILD freeze differs")
    expected = _mapping(build_rows[0], "build_targets[0]")

    with tempfile.TemporaryDirectory(prefix="o1-p8-causal-stream-") as temporary:
        workspace = Path(temporary)
        native_build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-o1-p8-causal-stream",
        )
        cnf = workspace / "build-0000.cnf"
        report = workspace / "build-0000.instance.json"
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
        if (
            instance.key_unit_clause_count != 0
            or instance.assumption_unit_clause_count != 0
            or verification.get("ok") is not True
            or instance.instance_sha256 != expected.get("instance_sha256")
        ):
            raise P8CausalStreamError("BUILD-0000 public Full256 CNF differs")
        potential = potentials["primary"]
        potential_path = workspace / "primary.pot"
        decision_path = workspace / "primary.vars"
        potential_sha = isolated._write_potential(potential_path, potential)
        decision_count, decision_sha = isolated._write_decision_variables(
            decision_path, potential_fields["primary"]
        )
        arms: dict[str, dict[str, object]] = {}
        for name in ("identity", "primary"):
            remaining = MAXIMUM_WALL_SECONDS - (time.perf_counter() - started)
            if remaining <= 0.0:
                raise P8CausalStreamError("causal-stream wall budget exhausted")
            arms[name] = _run_arm(
                executable=native_build.executable,
                cnf=cnf,
                name=name,
                public=public,
                potential_path=potential_path if name == "primary" else None,
                decision_path=decision_path if name == "primary" else None,
                timeout_seconds=remaining,
            )

        # Freeze every public transcript before materializing BUILD truth.
        global_transcript_freeze_sha256 = hashlib.sha256(
            _canonical_bytes(
                [arms[name]["transcript_sha256"] for name in ("identity", "primary")]
            )
        ).hexdigest()
        pre_label_freeze_sha256 = hashlib.sha256(
            _canonical_bytes(
                {
                    "target_id": "build-0000",
                    "public_view_sha256": public.digest(),
                    "instance_sha256": instance.instance_sha256,
                    "coordinates": list(COORDINATES),
                    "potential_sha256": potential_sha,
                    "decision_variables_sha256": decision_sha,
                    "arms": {
                        name: _stable_arm_payload(arms[name])
                        for name in ("identity", "primary")
                    },
                }
            )
        ).hexdigest()

        known = make_deterministic_known_target(
            seed=isolated.BUILD_SEED, split="BUILD", index=0
        )
        if (
            known.target_id != "build-0000"
            or known.key_sha256 != expected.get("truth_key_sha256")
            or known.public.digest() != public.digest()
        ):
            raise P8CausalStreamError("late BUILD truth boundary differs")
        true_mask = isolated._truth_mask(known._key, COORDINATES)
        true_ordinal = next(
            ordinal for ordinal in range(CELL_COUNT) if _gray_mask(ordinal) == true_mask
        )
        exact_recoveries: list[dict[str, object]] = []
        public_preimages: list[dict[str, object]] = []
        for name, arm in arms.items():
            unsat_masks = arm["unsat_masks"]
            if not isinstance(unsat_masks, list) or true_mask in unsat_masks:
                raise P8CausalStreamError(f"{name} pruned the true P8 cell")
            statistics = _mapping(arm["cell_statistics"], f"{name}.cell_statistics")
            statuses = statistics.get("status_by_ordinal")
            if not isinstance(statuses, list) or len(statuses) != CELL_COUNT:
                raise P8CausalStreamError(f"{name} status vector differs")
            arm["true_cell_status"] = statuses[true_ordinal]
            arm["true_cell_survived"] = True
            models = arm.get("verified_sat_models")
            if not isinstance(models, list):
                raise P8CausalStreamError(f"{name} SAT inventory differs")
            for raw_model in models:
                if not isinstance(raw_model, dict):
                    raise P8CausalStreamError(f"{name} SAT model differs")
                raw_model["matches_build_truth"] = (
                    raw_model.get("key_sha256") == known.key_sha256
                )
                summary = {
                    "arm": name,
                    "ordinal": raw_model.get("ordinal"),
                    "mask": raw_model.get("mask"),
                    "key_hex": raw_model.get("key_hex"),
                    "key_sha256": raw_model.get("key_sha256"),
                    "matches_build_truth": raw_model["matches_build_truth"],
                }
                public_preimages.append(summary)
                if raw_model["matches_build_truth"] is True:
                    exact_recoveries.append(summary)

        identity_survivors = _integer(
            arms["identity"]["survivor_count"], "identity.survivor_count"
        )
        primary_survivors = _integer(
            arms["primary"]["survivor_count"], "primary.survivor_count"
        )
        identity_gain = math.log2(CELL_COUNT / identity_survivors)
        primary_gain = math.log2(CELL_COUNT / primary_survivors)
        o1_increment = math.log2(identity_survivors / primary_survivors)
        primary_exact = [row for row in exact_recoveries if row["arm"] == "primary"]
        if exact_recoveries:
            classification = "P8_CAUSAL_EXACT_KEY_RECOVERY"
        elif public_preimages:
            classification = "P8_CAUSAL_PUBLIC_PREIMAGE_RECOVERY"
        elif primary_survivors < identity_survivors and primary_survivors < CELL_COUNT:
            classification = "P8_CAUSAL_O1_DOMAIN_SIGNAL"
        elif identity_survivors < CELL_COUNT or primary_survivors < CELL_COUNT:
            classification = "GENERIC_INCREMENTAL_P8_DOMAIN_GAIN"
        else:
            classification = "NO_PERSISTENT_P8_ACTIVATION"

        elapsed = time.perf_counter() - started
        parent_cpu = time.process_time() - cpu_started
        child_cpu = _children_cpu_seconds() - child_cpu_started
        process_peak = _peak_rss_bytes()
        maximum_native_peak = max(
            _integer(
                arms[name]["maximum_native_peak_rss_bytes"],
                f"{name}.maximum_native_peak_rss_bytes",
            )
            for name in ("identity", "primary")
        )
        resources = {
            "wall_seconds": elapsed,
            "parent_cpu_seconds": parent_cpu,
            "child_cpu_seconds": child_cpu,
            "process_peak_rss_bytes": process_peak,
            "maximum_native_peak_rss_bytes": maximum_native_peak,
            "requested_conflicts": 2 * CELL_COUNT * CONFLICT_LIMIT,
            "native_processes": 2,
            "maximum_concurrent_cpu_processes": 2,
            "wall_budget_seconds": MAXIMUM_WALL_SECONDS,
            "memory_budget_bytes": MAXIMUM_PEAK_RSS_BYTES,
            "budget_passed": elapsed <= MAXIMUM_WALL_SECONDS
            and max(process_peak, maximum_native_peak) <= MAXIMUM_PEAK_RSS_BYTES,
            "development_label_reads": 0,
            "fresh_targets": 0,
            "page_burns": 0,
            "sibling_reads": 0,
            "sibling_writes": 0,
            "mps_or_gpu": False,
        }
        result: dict[str, object] = {
            "schema": SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "scope": "BUILD_0000_PERSISTENT_CAUSAL_P8",
            "recorded_at": started_at,
            "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "hypothesis": (
                "retaining assumption-safe learned clauses across the frozen "
                "P8 Gray stream converts wrong-cell work into certified domain "
                "removal or exact Full256 recovery"
            ),
            "classification": classification,
            "mechanism": {
                "primitive": "RFC 8439 ChaCha20 block, 20 rounds",
                "unknown_key_bits": 256,
                "coordinates": list(COORDINATES),
                "coordinate_support": {
                    str(variable): support[variable] for variable in COORDINATES
                },
                "schedule": "binary-reflected-gray",
                "cell_count": CELL_COUNT,
                "fixed_bits_per_cell": 8,
                "free_bits_per_cell": RESIDUAL_BITS,
                "keys_per_cell": "2^248",
                "requested_conflicts_per_cell": CONFLICT_LIMIT,
                "learned_clause_lifecycle": "retained-across-assumption-solves",
                "reader_sha256": isolated.READER_SHA256,
                "potential_sha256": potential_sha,
                "decision_variable_count": decision_count,
                "decision_variables_sha256": decision_sha,
                "calibration": calibration["primary"],
            },
            "metrics": {
                "survivors": {
                    "identity": identity_survivors,
                    "primary": primary_survivors,
                },
                "certified_unsat_cells": {
                    "identity": CELL_COUNT - identity_survivors,
                    "primary": CELL_COUNT - primary_survivors,
                },
                "certified_domain_gain_bits": {
                    "identity": identity_gain,
                    "primary": primary_gain,
                },
                "strict_o1_increment_bits": o1_increment,
                "publicly_verified_preimages": len(public_preimages),
                "exact_build_key_recoveries": len(exact_recoveries),
                "primary_exact_key_recoveries": len(primary_exact),
                "exact_key_recovery": bool(exact_recoveries),
                "recovered_key_bits": 256 if exact_recoveries else 0,
                "public_preimages": public_preimages,
            },
            "claim_boundary": {
                "all_256_key_bits_unknown_at_search": True,
                "build_in_sample_mechanism_test": True,
                "transfer_claimed": False,
                "fresh_target_claimed": False,
                "o1_domain_gain_claimed": primary_survivors < identity_survivors
                and primary_survivors < CELL_COUNT,
                "generic_incremental_domain_gain_claimed": identity_survivors
                < CELL_COUNT,
                "exact_key_recovery_claimed": bool(exact_recoveries),
            },
            "invariants": {
                "contract_sha256": CONTRACT_SHA256,
                "self_check_sha256": _self_check(),
                "pre_label_freeze_sha256": pre_label_freeze_sha256,
                "global_transcript_freeze_sha256": global_transcript_freeze_sha256,
                "truth_materialized_after_both_transcripts": True,
                "truth_key_sha256": known.key_sha256,
                "truth_mask": true_mask,
                "truth_ordinal": true_ordinal,
                "true_cell_survived_both_arms": True,
            },
            "arms": arms,
            "resources": resources,
            "source": {
                "contract_path": str(CONTRACT_PATH.relative_to(ROOT)),
                "contract_document_sha256": sha256_file(CONTRACT_PATH),
                "screen_path": str(Path(__file__).resolve().relative_to(ROOT)),
                "screen_sha256": sha256_file(Path(__file__).resolve()),
                "native_path": str(NATIVE_SOURCE.relative_to(ROOT)),
                "native_sha256": sha256_file(NATIVE_SOURCE),
                "native_build": native_build.describe(),
                "o1c43_config_sha256": sha256_file(isolated.CONFIG_PATH),
                "o1c43_build_freeze_sha256": sha256_file(isolated.FREEZE_PATH),
                "field_sha256": sha256_file(isolated._field_paths()[0]),
                "template_sha256": sha256_file(template),
                "semantic_map_sha256": sha256_file(semantic_map),
                "instance_sha256": instance.instance_sha256,
                "instance_report_sha256": sha256_file(report),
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
            raise P8CausalStreamError("final scientific payload hash differs")
        if not resources["budget_passed"]:
            raise P8CausalStreamError("causal-stream resource budget exceeded")
        return result


def main() -> int:
    if len(sys.argv) != 1:
        raise P8CausalStreamError("this frozen scratch accepts no arguments")
    result = run()
    sys.stdout.buffer.write(_canonical_bytes(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
