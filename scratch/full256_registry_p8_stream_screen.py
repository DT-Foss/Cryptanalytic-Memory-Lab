"""Persistent P8 Gray streams on eight-block APPLE8 with/without O1C-0110.

This is a conditional reopen of the completed P8 mechanism.  Coordinates,
Gray order, seed and per-cell horizon remain fixed; only the upstream public
formula changes from the old one-block field to C8 and C8 plus the complete
score-threshold registry.  All attacker-side rows freeze before historical
truth is read.  Solver UNSAT rows remain candidates until a hit-only checked
proof reproduction promotes them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import resource
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence

from o1_crypto_lab.living_inverse import PublicTargetView
from o1_crypto_lab.o1_relational_search import build_native_guided_search

import full256_causal_registry_backbone_screen as backbone


ATTEMPT_ID = "SCRATCH-FULL256-REGISTRY-P8-STREAM-A"
SCHEMA = "o1-256-full256-registry-p8-stream-screen-v1"
FREEZE_SCHEMA = "o1-256-full256-registry-p8-stream-freeze-v1"
NATIVE_HEADER_SCHEMA = "o1-256-cadical-p8-causal-stream-header-v1"
NATIVE_CELL_SCHEMA = "o1-256-cadical-p8-causal-stream-cell-v1"
ROOT = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = ROOT / "scratch/cadical_o1_p8_causal_stream.cpp"
NATIVE_SOURCE_SHA256 = (
    "7e1a58d86c897c08e3398f231d1cb00e10897fdb464bbcc4c8c91188d2c95bc2"
)
VERIFY_SOURCE = ROOT / "scratch/cadical_full256_causal_registry_backbone.cpp"
VERIFY_SOURCE_SHA256 = (
    "5c85b77296c286279cf0bdff882a94097cd3bf4f7fd16ffc89d9efd3e215ce09"
)
COORDINATES = (119, 121, 123, 124, 139, 164, 165, 166)
CONFLICT_LIMIT = 512
SEED = 0
CELL_COUNT = 256
RESIDUAL_BITS = 248
ARM_TIMEOUT_SECONDS = 3_600.0
MAXIMUM_PROCESS_RSS_BYTES = 1_610_612_736
MAXIMUM_NATIVE_OUTPUT_BYTES = 4 * 1024 * 1024
NATIVE_SETUP_TIMEOUT_SECONDS = 120.0


class RegistryP8StreamError(RuntimeError):
    """A frozen input, persistent transcript, or truth boundary differs."""


def _canonical_bytes(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError) as exc:
        raise RegistryP8StreamError("document is not canonical JSON") from exc


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def _peak_rss_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)


def _children_cpu_seconds() -> float:
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return float(usage.ru_utime + usage.ru_stime)


def _process_group_rss(pgid: int) -> tuple[int, int]:
    try:
        completed = subprocess.run(
            ["ps", "-axo", "pid=,pgid=,rss="],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 0, 0
    if completed.returncode:
        return 0, 0
    parent = 0
    total = 0
    for line in completed.stdout.splitlines():
        fields = line.split()
        if len(fields) != 3:
            continue
        try:
            pid, group, rss_kib = (int(field) for field in fields)
        except ValueError:
            continue
        if group == pgid:
            rss = rss_kib * 1024
            total += rss
            if pid == pgid:
                parent = rss
    return parent, total


def _watch_native_resources(
    pid: int, stop: threading.Event, violation: list[str]
) -> None:
    while not stop.wait(0.2):
        parent, total = _process_group_rss(pid)
        if max(parent, total) > MAXIMUM_PROCESS_RSS_BYTES:
            violation.append("persistent native process exceeded 1.5 GiB")
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            return


def _read_native_line(
    process: subprocess.Popen[bytes],
    *,
    deadline: float,
    violation: Sequence[str],
) -> bytes:
    if process.stdout is None:
        raise RegistryP8StreamError("native stdout pipe is absent")
    while True:
        if violation:
            raise RegistryP8StreamError(violation[0])
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise RegistryP8StreamError("native P8 output deadline expired")
        ready, _, _ = select.select([process.stdout], [], [], min(0.25, remaining))
        if ready:
            return process.stdout.readline()
        if process.poll() is not None:
            return process.stdout.readline()


def _run_native_jsonl(
    executable: Path,
    command_tail: Sequence[str],
    *,
    arm_name: str,
) -> list[dict[str, object]]:
    command = [str(executable), *command_tail]
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        raise RegistryP8StreamError("native P8 helper failed to start") from exc
    stop = threading.Event()
    violation: list[str] = []
    watcher = threading.Thread(
        target=_watch_native_resources,
        args=(process.pid, stop, violation),
        daemon=True,
    )
    watcher.start()
    started = time.monotonic()
    rows: list[dict[str, object]] = []
    byte_count = 0
    try:
        for index in range(CELL_COUNT + 1):
            deadline = (
                started + NATIVE_SETUP_TIMEOUT_SECONDS
                if index == 0
                else started + ARM_TIMEOUT_SECONDS
            )
            raw = _read_native_line(
                process, deadline=deadline, violation=violation
            )
            if not raw:
                return_code = process.wait(timeout=5.0)
                stderr = (
                    process.stderr.read().decode("utf-8", errors="replace").strip()
                    if process.stderr is not None
                    else ""
                )
                detail = stderr or f"exit status {return_code}"
                raise RegistryP8StreamError(
                    f"native P8 JSONL ended at {index}/{CELL_COUNT + 1}: {detail}"
                )
            byte_count += len(raw)
            if byte_count > MAXIMUM_NATIVE_OUTPUT_BYTES:
                raise RegistryP8StreamError("native P8 output byte cap exceeded")
            try:
                value = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise RegistryP8StreamError(
                    f"native P8 row {index} is not JSON"
                ) from exc
            if not isinstance(value, dict):
                raise RegistryP8StreamError(f"native P8 row {index} is not an object")
            rows.append(value)
            if index and index % 32 == 0:
                print(
                    f"registry P8: {arm_name} {index}/256 cells",
                    file=sys.stderr,
                    flush=True,
                )
        remaining = max(0.0, started + ARM_TIMEOUT_SECONDS - time.monotonic())
        try:
            return_code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise RegistryP8StreamError("native P8 arm timeout expired") from exc
        if process.stdout is None or process.stderr is None:
            raise RegistryP8StreamError("native P8 pipe is absent")
        trailing = process.stdout.read()
        stderr = process.stderr.read().decode("utf-8", errors="replace").strip()
        byte_count += len(trailing)
        if trailing.strip() or byte_count > MAXIMUM_NATIVE_OUTPUT_BYTES:
            raise RegistryP8StreamError("native P8 output contains extra rows")
        if violation:
            raise RegistryP8StreamError(violation[0])
        if return_code != 0 or stderr:
            detail = stderr or f"exit status {return_code}"
            raise RegistryP8StreamError(f"native P8 helper failed: {detail}")
        return rows
    finally:
        stop.set()
        watcher.join(timeout=3.0)
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def _integer(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RegistryP8StreamError(f"{name} is not an integer")
    return value


def _gray_mask(ordinal: int) -> int:
    return ordinal ^ (ordinal >> 1)


def _truth_mask(key: bytes) -> int:
    mask = 0
    for offset, variable in enumerate(COORDINATES):
        bit = variable - 1
        mask |= ((key[bit // 8] >> (bit % 8)) & 1) << offset
    return mask


def _model_matches_public8(model: bytes, public: PublicTargetView) -> bool:
    return (
        backbone.chacha20_blocks(
            model,
            public.counter_schedule[0],
            public.nonce,
            public.block_count,
        )
        == public.output_blocks
    )


def _validate_native_values(
    values: Sequence[Mapping[str, object]],
    *,
    public: PublicTargetView | None,
) -> tuple[dict[str, object], list[dict[str, object]]]:
    if len(values) != CELL_COUNT + 1:
        raise RegistryP8StreamError("native P8 row count differs")
    header = dict(values[0])
    if (
        header.get("schema") != NATIVE_HEADER_SCHEMA
        or header.get("mode") != "internal"
        or header.get("cadical_version") != "3.0.0"
        or header.get("variables") != backbone.BASE_VARIABLE_COUNT
        or header.get("coordinates") != list(COORDINATES)
        or header.get("conflict_limit") != CONFLICT_LIMIT
        or header.get("seed") != SEED
        or header.get("cell_count") != CELL_COUNT
        or header.get("schedule") != "binary-reflected-gray"
        or header.get("learned_clause_lifecycle")
        != "retained-across-assumption-solves"
    ):
        raise RegistryP8StreamError("native P8 header differs")

    rows: list[dict[str, object]] = []
    cumulative_names = (
        "cumulative_conflicts",
        "cumulative_decisions",
        "cumulative_propagations",
    )
    delta_names = ("delta_conflicts", "delta_decisions", "delta_propagations")
    previous = dict.fromkeys(cumulative_names, 0)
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
            raise RegistryP8StreamError(f"native P8 row {ordinal} differs")
        for name in (*delta_names, *cumulative_names, "wall_microseconds", "peak_rss_bytes"):
            if _integer(row.get(name), f"row[{ordinal}].{name}") < 0:
                raise RegistryP8StreamError(f"row[{ordinal}].{name} is negative")
        for delta_name, cumulative_name in zip(
            delta_names, cumulative_names, strict=True
        ):
            delta = _integer(row[delta_name], f"row[{ordinal}].{delta_name}")
            cumulative = _integer(
                row[cumulative_name], f"row[{ordinal}].{cumulative_name}"
            )
            if cumulative != previous[cumulative_name] + delta:
                raise RegistryP8StreamError(
                    f"row[{ordinal}] cumulative {cumulative_name} differs"
                )
            previous[cumulative_name] = cumulative
        status = _integer(row["status"], f"row[{ordinal}].status")
        if status == 0 and _integer(
            row["delta_conflicts"], f"row[{ordinal}].delta_conflicts"
        ) < CONFLICT_LIMIT:
            raise RegistryP8StreamError("UNKNOWN cell stopped before its horizon")
        model_hex = row.get("key_model_hex")
        if status == 10:
            if not isinstance(model_hex, str) or len(model_hex) != 64:
                raise RegistryP8StreamError("SAT cell lacks a 256-bit key model")
            try:
                model = bytes.fromhex(model_hex)
            except ValueError as exc:
                raise RegistryP8StreamError("SAT cell key is not hex") from exc
            for offset, variable in enumerate(COORDINATES):
                bit = variable - 1
                if ((model[bit // 8] >> (bit % 8)) & 1) != (
                    (mask >> offset) & 1
                ):
                    raise RegistryP8StreamError("SAT model violates its P8 cell")
            if public is not None and not _model_matches_public8(model, public):
                raise RegistryP8StreamError("SAT model fails public 8-block relation")
        elif model_hex is not None:
            raise RegistryP8StreamError("non-SAT cell carries a key model")
        if _integer(row["peak_rss_bytes"], f"row[{ordinal}].peak_rss_bytes") > (
            MAXIMUM_PROCESS_RSS_BYTES
        ):
            raise RegistryP8StreamError("native P8 RSS boundary exceeded")
        if mask in seen_masks:
            raise RegistryP8StreamError("Gray schedule repeats a cell")
        seen_masks.add(mask)
        rows.append(row)
    if seen_masks != set(range(CELL_COUNT)):
        raise RegistryP8StreamError("Gray schedule does not cover every P8 cell")
    return header, rows


def _arm_summary(
    name: str,
    header: Mapping[str, object],
    rows: Sequence[Mapping[str, object]],
) -> dict[str, object]:
    unsat_masks = [
        _integer(row["mask"], "row.mask")
        for row in rows
        if row.get("status") == 20
    ]
    sat_models = [
        {
            "ordinal": _integer(row["ordinal"], "SAT ordinal"),
            "mask": _integer(row["mask"], "SAT mask"),
            "key_hex": row["key_model_hex"],
            "key_sha256": hashlib.sha256(
                bytes.fromhex(str(row["key_model_hex"]))
            ).hexdigest(),
        }
        for row in rows
        if row.get("status") == 10
    ]
    terminal = [row for row in rows if row.get("status") in (10, 20)]
    survivor_count = CELL_COUNT - len(unsat_masks)
    if survivor_count <= 0:
        raise RegistryP8StreamError(f"{name} removed every P8 cell")
    stable_rows = [
        {
            key: value
            for key, value in row.items()
            if key not in {"wall_microseconds", "peak_rss_bytes"}
        }
        for row in rows
    ]
    first_terminal = None
    if terminal:
        row = terminal[0]
        first_terminal = {
            "ordinal": row["ordinal"],
            "mask": row["mask"],
            "status": row["status"],
            "cumulative_conflicts": row["cumulative_conflicts"],
            "cumulative_decisions": row["cumulative_decisions"],
            "cumulative_propagations": row["cumulative_propagations"],
        }
    return {
        "name": name,
        "native_header": dict(header),
        "rows": [dict(row) for row in rows],
        "transcript_sha256": hashlib.sha256(
            _canonical_bytes({"header": header, "rows": stable_rows})
        ).hexdigest(),
        "unsat_masks": unsat_masks,
        "unsat_count": len(unsat_masks),
        "sat_count": len(sat_models),
        "unknown_count": sum(row.get("status") == 0 for row in rows),
        "survivor_count": survivor_count,
        "candidate_domain_gain_bits": math.log2(CELL_COUNT / survivor_count),
        "ambient_candidate_remaining_domain_bits": (
            RESIDUAL_BITS + math.log2(survivor_count)
        ),
        "publicly_verified_sat_models": sat_models,
        "first_terminal": first_terminal,
        "total_conflicts": sum(_integer(row["delta_conflicts"], "conflicts") for row in rows),
        "total_decisions": sum(_integer(row["delta_decisions"], "decisions") for row in rows),
        "total_propagations": sum(
            _integer(row["delta_propagations"], "propagations") for row in rows
        ),
        "native_wall_microseconds_sum": sum(
            _integer(row["wall_microseconds"], "wall") for row in rows
        ),
        "native_peak_rss_bytes": max(
            _integer(row["peak_rss_bytes"], "peak RSS") for row in rows
        ),
    }


def _run_arm(
    executable: Path,
    cnf: Path,
    *,
    name: str,
    public: PublicTargetView,
) -> dict[str, object]:
    values = _run_native_jsonl(
        executable,
        (
            "--cnf",
            str(cnf),
            "--mode",
            "internal",
            "--coordinates",
            ",".join(str(value) for value in COORDINATES),
            "--conflict-limit",
            str(CONFLICT_LIMIT),
            "--seed",
            str(SEED),
        ),
        arm_name=name,
    )
    header, rows = _validate_native_values(values, public=public)
    print(f"registry P8: {name} 256/256 cells", file=sys.stderr, flush=True)
    return _arm_summary(name, header, rows)


def _freeze_document(
    *,
    public_digest: str,
    augmented_sha256: str,
    registry_sha256: str,
    arms: Mapping[str, Mapping[str, object]],
) -> dict[str, object]:
    return {
        "schema": FREEZE_SCHEMA,
        "attempt_id": ATTEMPT_ID,
        "truth_or_reveal_read": False,
        "public_view_sha256": public_digest,
        "base_cnf_sha256": backbone.BASE_CNF_SHA256,
        "augmented_cnf_sha256": augmented_sha256,
        "registry_sha256": registry_sha256,
        "native_source_sha256": NATIVE_SOURCE_SHA256,
        "coordinates": list(COORDINATES),
        "schedule": "binary-reflected-gray",
        "seed": SEED,
        "conflict_limit_per_cell": CONFLICT_LIMIT,
        "arms": {name: dict(arm) for name, arm in arms.items()},
    }


def _self_test() -> dict[str, object]:
    schedule = [_gray_mask(ordinal) for ordinal in range(CELL_COUNT)]
    if set(schedule) != set(range(CELL_COUNT)) or any(
        (left ^ right).bit_count() != 1
        for left, right in zip(schedule, schedule[1:], strict=False)
    ):
        raise RegistryP8StreamError("Gray self-test failed")
    header: dict[str, object] = {
        "schema": NATIVE_HEADER_SCHEMA,
        "mode": "internal",
        "cadical_version": "3.0.0",
        "variables": backbone.BASE_VARIABLE_COUNT,
        "coordinates": list(COORDINATES),
        "conflict_limit": CONFLICT_LIMIT,
        "seed": SEED,
        "cell_count": CELL_COUNT,
        "schedule": "binary-reflected-gray",
        "learned_clause_lifecycle": "retained-across-assumption-solves",
    }
    rows: list[dict[str, object]] = []
    conflicts = decisions = propagations = 0
    for ordinal, mask in enumerate(schedule):
        conflicts += CONFLICT_LIMIT
        decisions += 1
        propagations += 2
        rows.append(
            {
                "schema": NATIVE_CELL_SCHEMA,
                "ordinal": ordinal,
                "mask": mask,
                "status": 0,
                "delta_conflicts": CONFLICT_LIMIT,
                "delta_decisions": 1,
                "delta_propagations": 2,
                "cumulative_conflicts": conflicts,
                "cumulative_decisions": decisions,
                "cumulative_propagations": propagations,
                "wall_microseconds": 1,
                "peak_rss_bytes": 1,
                "key_model_hex": None,
            }
        )
    parsed_header, parsed_rows = _validate_native_values(
        [header, *rows], public=None
    )
    arm = _arm_summary("synthetic", parsed_header, parsed_rows)
    if (
        arm["unknown_count"] != CELL_COUNT
        or arm["survivor_count"] != CELL_COUNT
        or arm["candidate_domain_gain_bits"] != 0.0
    ):
        raise RegistryP8StreamError("synthetic arm summary differs")
    try:
        _canonical_bytes({"bad": float("nan")})
    except RegistryP8StreamError:
        pass
    else:
        raise RegistryP8StreamError("nonfinite JSON was accepted")
    key = bytes(range(32))
    nonce = bytes(range(12))
    counters = tuple(range(7, 15))
    public = PublicTargetView(
        counter_schedule=counters,
        nonce=nonce,
        output_blocks=backbone.chacha20_blocks(key, counters[0], nonce, len(counters)),
    )
    public.validate()
    altered = bytes([key[0] ^ 1, *key[1:]])
    if not _model_matches_public8(key, public) or _model_matches_public8(
        altered, public
    ):
        raise RegistryP8StreamError("eight-block verifier self-test failed")
    return {
        "schema": "o1-256-full256-registry-p8-stream-self-test-v1",
        "passed": True,
        "science_artifacts_read": False,
        "historical_reveal_read": False,
        "checks": [
            "complete adjacent Gray schedule",
            "512-conflict UNKNOWN transcript",
            "zero-gain arm summary",
            "canonical JSON rejects nonfinite values",
            "eight-block SAT-model verification",
        ],
        "native_source_sha256": NATIVE_SOURCE_SHA256,
    }


def _science(output: Path) -> dict[str, object]:
    output = backbone._validated_output_path(output)  # noqa: SLF001
    started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    started = time.perf_counter()
    cpu_started = time.process_time()
    child_cpu_started = _children_cpu_seconds()
    if _sha256_file(NATIVE_SOURCE) != NATIVE_SOURCE_SHA256:
        raise RegistryP8StreamError("frozen P8 native source differs")
    if _sha256_file(VERIFY_SOURCE) != VERIFY_SOURCE_SHA256:
        raise RegistryP8StreamError("frozen verify native source differs")
    backbone._assert_file_seal(  # noqa: SLF001
        backbone.BASE_CNF, backbone.BASE_CNF_SHA256, "APPLE8 CNF"
    )
    backbone._assert_file_seal(  # noqa: SLF001
        backbone.POTENTIAL_PATH, backbone.POTENTIAL_SHA256, "potential"
    )
    page23_before = backbone._tree_snapshot(backbone.PAGE23_BUNDLE)  # noqa: SLF001
    publication, public = backbone._load_publication()  # noqa: SLF001
    registry = backbone._reconstruct_registry()  # noqa: SLF001
    field = backbone.CriticalityPotentialField.from_bytes(
        backbone.POTENTIAL_PATH.read_bytes()
    )

    with tempfile.TemporaryDirectory(
        prefix="o1-full256-registry-p8-stream-"
    ) as temporary:
        workspace = Path(temporary)
        augmented = backbone._write_augmented_cnf(  # noqa: SLF001
            backbone.BASE_CNF,
            workspace / "apple8-plus-o1c110-registry.cnf",
            registry.clauses,
            expected_source_sha256=backbone.BASE_CNF_SHA256,
            expected_variables=backbone.BASE_VARIABLE_COUNT,
            expected_base_clauses=backbone.BASE_CLAUSE_COUNT,
        )
        native_build = build_native_guided_search(
            source=NATIVE_SOURCE,
            output=workspace / "cadical-o1-p8-causal-stream",
        )
        verify_build = build_native_guided_search(
            source=VERIFY_SOURCE,
            output=workspace / "cadical-full256-registry-verify",
        )
        arms: dict[str, dict[str, object]] = {}
        for name, cnf in (
            ("base_c8", backbone.BASE_CNF),
            ("conditioned_c8_g3426", augmented.path),
        ):
            arms[name] = _run_arm(
                native_build.executable, cnf, name=name, public=public
            )

        freeze_document = _freeze_document(
            public_digest=public.digest(),
            augmented_sha256=augmented.sha256,
            registry_sha256=registry.sha256,
            arms=arms,
        )
        freeze_path, freeze_sha, freeze_bytes = backbone._write_freeze(  # noqa: SLF001
            workspace, freeze_document
        )
        _reveal, truth_key = backbone._load_reveal_after_freeze(  # noqa: SLF001
            publication, freeze_path, freeze_sha
        )
        survival_header, survival_row, survival_footer = (
            backbone._run_target_survival(  # noqa: SLF001
                verify_build.executable,
                augmented.path,
                truth_key,
                public,
                variables=backbone.BASE_VARIABLE_COUNT,
            )
        )
        assignment = backbone._truth_assignment(  # noqa: SLF001
            truth_key, public, registry.observed_variables
        )
        conditioned_truth = backbone._verify_conditioned_truth(  # noqa: SLF001
            registry, field, assignment
        )
        truth_mask = _truth_mask(truth_key)
        for name, arm in arms.items():
            unsat_masks = arm.get("unsat_masks")
            if not isinstance(unsat_masks, list) or truth_mask in unsat_masks:
                raise RegistryP8StreamError(f"{name} removes the true P8 cell")

        public_models: list[dict[str, object]] = []
        for name, arm in arms.items():
            models = arm.get("publicly_verified_sat_models")
            if not isinstance(models, list):
                raise RegistryP8StreamError(f"{name} SAT model list differs")
            for raw in models:
                if not isinstance(raw, dict):
                    raise RegistryP8StreamError("SAT model record differs")
                public_models.append(
                    {
                        **raw,
                        "arm": name,
                        "matches_late_truth": raw.get("key_hex") == truth_key.hex(),
                    }
                )
        base_survivors = _integer(arms["base_c8"]["survivor_count"], "base survivors")
        conditioned_survivors = _integer(
            arms["conditioned_c8_g3426"]["survivor_count"],
            "conditioned survivors",
        )
        pending_unsat = sum(
            _integer(arm["unsat_count"], f"{name}.unsat_count")
            for name, arm in arms.items()
        )
        if public_models:
            classification = "RETROSPECTIVE_EXACT_PUBLIC_FULL256_PREIMAGE"
        elif pending_unsat:
            classification = "RETROSPECTIVE_P8_CELL_CANDIDATES_PENDING_CHECKED_PROOF"
        else:
            classification = "RETROSPECTIVE_NO_P8_ACTIVATION_AT_FIXED_HORIZON"

        result: dict[str, object] = {
            "schema": SCHEMA,
            "attempt_id": ATTEMPT_ID,
            "classification": classification,
            "started_at": started_at,
            "completed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "claim_boundary": {
                "retrospective_experiment": True,
                "blind_fresh_recovery_claimed": False,
                "all_512_cells_frozen_before_historical_reveal_read": True,
                "persistent_learning_within_arm_only": True,
                "fresh_solver_between_arms": True,
                "unsat_candidates_require_hit_only_checked_proof": True,
                "unsat_candidates_promoted_without_checked_proof": False,
                "page23_or_prior_runs_modified": False,
            },
            "mechanism": {
                "coordinates_one_based": list(COORDINATES),
                "schedule": "binary-reflected-gray",
                "cell_count_per_arm": CELL_COUNT,
                "fixed_bits_per_cell": 8,
                "free_bits_per_cell": RESIDUAL_BITS,
                "keys_per_cell": "2^248",
                "seed": SEED,
                "conflict_limit_per_cell": CONFLICT_LIMIT,
                "native_source_sha256": NATIVE_SOURCE_SHA256,
            },
            "sources": {
                "base_cnf_sha256": backbone.BASE_CNF_SHA256,
                "augmented_cnf": augmented.describe(),
                "registry_sha256": registry.sha256,
                "registry_clause_count": registry.clause_count,
                "registry_literal_count": registry.literal_count,
                "public_view_sha256": public.digest(),
                "runner_sha256": _sha256_file(Path(__file__)),
                "native_build": native_build.describe(),
                "verify_native_build": verify_build.describe(),
            },
            "attacker_freeze": {
                "sha256": freeze_sha,
                "serialized_bytes": freeze_bytes,
                "document": freeze_document,
            },
            "arms": arms,
            "science": {
                "base_candidate_survivors": base_survivors,
                "conditioned_candidate_survivors": conditioned_survivors,
                "base_candidate_domain_gain_bits": math.log2(
                    CELL_COUNT / base_survivors
                ),
                "conditioned_candidate_domain_gain_bits": math.log2(
                    CELL_COUNT / conditioned_survivors
                ),
                "registry_incremental_candidate_gain_bits": math.log2(
                    base_survivors / conditioned_survivors
                ),
                "pending_unsat_cell_candidate_count": pending_unsat,
                "promoted_exact_unsat_cell_count": 0,
                "promoted_attacker_valid_entropy_gain_bits": 0.0,
                "publicly_verified_sat_models": public_models,
                "public_preimage_count": len(public_models),
            },
            "late_target_survival": {
                "truth_mask": truth_mask,
                "public_8_of_8_verified": True,
                "conditioned_domain": conditioned_truth,
                "native_header": survival_header,
                "native_result": survival_row,
                "native_resource_footer": survival_footer,
                "truth_key_sha256": hashlib.sha256(truth_key).hexdigest(),
            },
            "resources": {
                "wall_seconds": time.perf_counter() - started,
                "process_cpu_seconds": time.process_time() - cpu_started,
                "child_cpu_seconds": _children_cpu_seconds() - child_cpu_started,
                "process_peak_rss_bytes": _peak_rss_bytes(),
                "native_process_rss_limit_bytes": MAXIMUM_PROCESS_RSS_BYTES,
                "arm_timeout_seconds": ARM_TIMEOUT_SECONDS,
                "mps_or_gpu": False,
                "page_burns": 0,
                "fresh_targets": 0,
                "development_label_reads": 0,
                "sibling_reads": 0,
                "sibling_writes": 0,
            },
        }
        if _peak_rss_bytes() > MAXIMUM_PROCESS_RSS_BYTES:
            raise RegistryP8StreamError("Python process RSS boundary exceeded")
        if backbone._tree_snapshot(backbone.PAGE23_BUNDLE) != page23_before:  # noqa: SLF001
            raise RegistryP8StreamError("Page-23 bundle changed during P8 screen")
        backbone._assert_file_seal(  # noqa: SLF001
            backbone.BASE_CNF, backbone.BASE_CNF_SHA256, "APPLE8 CNF post-run"
        )
        if _sha256_file(NATIVE_SOURCE) != NATIVE_SOURCE_SHA256:
            raise RegistryP8StreamError("P8 native source changed during run")
        backbone._atomic_output(output, result)  # noqa: SLF001
        return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Persistent P8 streams on C8 and C8 plus O1C-0110 registry."
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--self-test", action="store_true")
    return parser


def main() -> int:
    arguments = _parser().parse_args()
    try:
        if arguments.self_test:
            if arguments.output is not None:
                raise RegistryP8StreamError("--self-test forbids --output")
            result = _self_test()
        else:
            if arguments.output is None:
                raise RegistryP8StreamError("science run requires --output")
            result = _science(arguments.output)
    except (RegistryP8StreamError, backbone.CausalRegistryBackboneError) as exc:
        print(f"full256_registry_p8_stream_screen: {exc}", file=sys.stderr)
        return 1
    print(_canonical_bytes(result).decode("ascii"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
