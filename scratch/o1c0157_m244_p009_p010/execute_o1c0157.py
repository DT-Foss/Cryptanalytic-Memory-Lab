#!/usr/bin/env python3
"""Execute the sealed O1C-0157 direct M242 query exactly once."""

from __future__ import annotations

import json
import os
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Mapping, Sequence

import o1c0157_preflight as target


MAXIMUM_OUTPUT_BYTES = 1 << 20
ZERO_MASK_HEX = "00" * 32
RUN_LOCK = target.WORK / ".O1C0157_M244_P009_P010_RUNNING"


class ExecutionError(RuntimeError):
    """A preflight seal, native result, or atomic output invariant differs."""


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ExecutionError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ExecutionError(f"{label} is not an integer >= {minimum}")
    return value


def strict_json(path: Path, label: str) -> Mapping[str, object]:
    try:
        raw = path.read_bytes()
        value = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ExecutionError(f"{label} is unavailable or invalid") from exc
    if raw != target.canonical(value) + b"\n":
        raise ExecutionError(f"{label} is not canonical JSON")
    return object_(value, label)


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def load_preflight() -> tuple[Mapping[str, object], Mapping[str, object], list[str]]:
    envelope = strict_json(target.PREFLIGHT_RESULT, "O1C-0157 preflight")
    payload = object_(envelope.get("scientific_payload"), "scientific payload")
    if (
        envelope.get("schema") != "o1c0157-m244-p009-p010-preflight-envelope-v1"
        or envelope.get("attempt_id") != target.ATTEMPT_ID
        or envelope.get("decision") != "GO"
        or target.sha256_bytes(target.canonical(payload))
        != envelope.get("scientific_payload_sha256")
    ):
        raise ExecutionError("O1C-0157 preflight envelope differs")
    expected_payload = target.build_payload()
    if payload != expected_payload:
        raise ExecutionError("O1C-0157 full reconstructed preflight payload differs")
    implementation = object_(payload.get("implementation"), "implementation")
    for name, receipt in implementation.items():
        artifact = object_(receipt, f"implementation {name}")
        raw_path = artifact.get("path")
        if not isinstance(raw_path, str):
            raise ExecutionError(f"implementation path differs: {name}")
        path = target.ROOT / raw_path
        if (
            not path.is_file()
            or path.is_symlink()
            or target.sha256_path(path) != artifact.get("sha256")
            or path.stat().st_size != artifact.get("bytes")
        ):
            raise ExecutionError(f"implementation seal differs: {name}")
    toolchain = object_(payload.get("toolchain"), "toolchain")
    for name, path, expected in (
        ("cadical_header", target.CADICAL_HEADER, target.CADICAL_HEADER_SHA256),
        (
            "cadical_static_archive",
            target.CADICAL_ARCHIVE,
            target.CADICAL_ARCHIVE_SHA256,
        ),
    ):
        receipt = object_(toolchain.get(name), f"toolchain {name}")
        if (
            receipt.get("path") != str(path)
            or receipt.get("sha256") != expected
            or not path.is_file()
            or path.is_symlink()
            or target.sha256_path(path) != expected
        ):
            raise ExecutionError(f"toolchain seal differs: {name}")
    launch = object_(payload.get("launch"), "launch")
    raw_argv = launch.get("semantic_argv")
    if (
        not isinstance(raw_argv, list)
        or any(not isinstance(item, str) for item in raw_argv)
        or raw_argv != target.semantic_argv()
        or launch.get("live_path") != str(target.LIVE_RESULT.relative_to(target.ROOT))
        or launch.get("stderr_path")
        != str(target.STDERR_RESULT.relative_to(target.ROOT))
        or launch.get("result_path")
        != str(target.FINAL_RESULT.relative_to(target.ROOT))
    ):
        raise ExecutionError("sealed launch contract differs")
    if target.sha256_path(target.CNF) != target.CNF_SHA256:
        raise ExecutionError("scientific CNF seal differs at execution boundary")
    return envelope, payload, list(raw_argv)


def absolute_command(semantic_argv: Sequence[str]) -> list[str]:
    command = list(semantic_argv)
    command[0] = str(target.ROOT / command[0])
    cnf_index = command.index("--cnf") + 1
    command[cnf_index] = str(target.ROOT / command[cnf_index])
    return command


def validate_model(model_hex: object) -> str:
    if (
        not isinstance(model_hex, str)
        or len(model_hex) != 64
        or any(character not in "0123456789abcdef" for character in model_hex)
    ):
        raise ExecutionError("SAT full key model encoding differs")
    model = bytes.fromhex(model_hex)
    candidate = bytes.fromhex(target.CANDIDATE_HEX)
    query = bytes.fromhex(target.M242_MASK_HEX)
    if any(
        (left ^ right) & selected
        for left, right, selected in zip(model, candidate, query, strict=True)
    ):
        raise ExecutionError("SAT full key model violates M242 assumptions")
    return model_hex


def validate_record(record: Mapping[str, object]) -> dict[str, object]:
    status = integer(record.get("status"), "native status")
    if status not in (0, 10, 20):
        raise ExecutionError("native status differs")
    core_mask = record.get("failed_core_mask_hex")
    if not isinstance(core_mask, str):
        raise ExecutionError("native failed-core mask is absent")
    core_width = integer(record.get("failed_core_width"), "failed-core width")
    common_expected = {
        "schema": "o1c0157-m244-p009-p010-query-v1",
        "cadical_version": "3.0.0",
        "key_variables": 256,
        "candidate_hex": target.CANDIDATE_HEX,
        "injected_clause_mask_hex": target.M244_MASK_HEX,
        "injected_clause_width": 244,
        "injected_clause_sha256": target.M244_CLAUSE_SHA256,
        "injection_before_root_propagation": True,
        "attempted_drop_mask_hex": target.DROP_MASK_HEX,
        "query_mask_hex": target.M242_MASK_HEX,
        "query_width": 242,
        "query_clause_sha256": target.M242_CLAUSE_SHA256,
        "removed_variables": [9, 10],
        "conflict_limit": 4096,
        "seed": 0,
    }
    if any(record.get(key) != value for key, value in common_expected.items()):
        raise ExecutionError("native frozen query identity differs")
    integer(record.get("formula_variables"), "formula variables", 256)
    conflicts = integer(record.get("delta_conflicts"), "delta conflicts")
    decisions = integer(record.get("delta_decisions"), "delta decisions")
    propagations = integer(record.get("delta_propagations"), "delta propagations")
    wall = integer(record.get("wall_microseconds"), "wall microseconds")
    rss = integer(record.get("peak_rss_bytes"), "peak RSS bytes", 1)
    telemetry = {
        "delta_conflicts": conflicts,
        "delta_decisions": decisions,
        "delta_propagations": propagations,
        "wall_microseconds": wall,
        "peak_rss_bytes": rss,
    }

    if status == 20:
        if (
            target.mask_width(core_mask) != core_width
            or core_width <= 0
            or core_width > 242
            or not target.mask_subset(core_mask, target.M242_MASK_HEX)
            or record.get("key_model_hex") is not None
        ):
            raise ExecutionError("status-20 failed core differs")
        projection = target.exact_projection(core_mask)
        return {
            "classification": "EXACT_STATUS20_CORE",
            "status": 20,
            "failed_core_mask_hex": core_mask,
            "failed_core_width": core_width,
            "direct_clause_sha256": projection["direct_clause_sha256"],
            "exact_projection": projection,
            "key_model_hex": None,
            "telemetry_only": False,
            **telemetry,
        }
    if core_mask != ZERO_MASK_HEX or core_width != 0:
        raise ExecutionError("non-UNSAT native result contains a failed core")
    if status == 10:
        model = validate_model(record.get("key_model_hex"))
        return {
            "classification": "SAT_MODEL_REQUIRES_INDEPENDENT_PUBLIC_VERIFICATION",
            "status": 10,
            "failed_core_mask_hex": ZERO_MASK_HEX,
            "failed_core_width": 0,
            "direct_clause_sha256": None,
            "exact_projection": None,
            "key_model_hex": model,
            "independent_eight_block_verification": "PENDING",
            "telemetry_only": False,
            **telemetry,
        }
    if record.get("key_model_hex") is not None or conflicts < 4096:
        raise ExecutionError("status-0 telemetry boundary differs")
    return {
        "classification": "UNKNOWN_TELEMETRY_ONLY",
        "status": 0,
        "failed_core_mask_hex": ZERO_MASK_HEX,
        "failed_core_width": 0,
        "direct_clause_sha256": None,
        "exact_projection": None,
        "key_model_hex": None,
        "telemetry_only": True,
        **telemetry,
    }


def reserve_execution() -> None:
    protected = (
        target.LIVE_RESULT,
        target.STDERR_RESULT,
        target.FINAL_RESULT,
        RUN_LOCK,
    )
    existing = [str(path) for path in protected if path.exists() or path.is_symlink()]
    if existing:
        raise ExecutionError(
            "refusing overwrite or duplicate execution: " + ", ".join(existing)
        )
    payload = (
        target.canonical(
            {
                "schema": "o1c0157-m244-p009-p010-running-lock-v1",
                "controller_pid": os.getpid(),
                "created_at": now(),
            }
        )
        + b"\n"
    )
    target.atomic_create(RUN_LOCK, payload, 0o444)


def execute() -> Mapping[str, object]:
    envelope, payload, semantic_argv = load_preflight()
    reserve_execution()
    started = time.monotonic()
    try:
        process = subprocess.run(
            absolute_command(semantic_argv),
            cwd=target.ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            start_new_session=True,
        )
        elapsed = time.monotonic() - started
        # A completed scientific process is an already-paid receipt.  Preserve
        # its raw streams before interpreting return code, JSON, or semantics.
        target.atomic_create(target.STDERR_RESULT, process.stderr)
        target.atomic_create(target.LIVE_RESULT, process.stdout)
        if (
            len(process.stdout) > MAXIMUM_OUTPUT_BYTES
            or len(process.stderr) > MAXIMUM_OUTPUT_BYTES
        ):
            raise ExecutionError("native output is oversized")
        if process.returncode != 0:
            raise ExecutionError(
                f"native process failed with return code {process.returncode}"
            )
        if process.stderr:
            raise ExecutionError("native process emitted unexpected stderr")
        lines = process.stdout.splitlines(keepends=True)
        if len(lines) != 1 or not lines[0].endswith(b"\n"):
            raise ExecutionError(
                "native process did not emit exactly one complete JSONL row"
            )
        try:
            native_record = object_(json.loads(lines[0]), "native record")
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ExecutionError("native record is not JSON") from exc
        outcome = validate_record(native_record)

        preflight_sha = target.sha256_path(target.PREFLIGHT_RESULT)
        result = {
            "schema": "o1c0157-m244-p009-p010-result-v1",
            "attempt_id": target.ATTEMPT_ID,
            "recorded_at": now(),
            "status": outcome["status"],
            "classification": outcome["classification"],
            "query": object_(payload.get("query"), "preflight query"),
            "native_record": native_record,
            "validated_outcome": outcome,
            "execution": {
                "native_return_code": process.returncode,
                "scientific_query_count": 1,
                "wall_seconds_including_load": elapsed,
                "semantic_argv": semantic_argv,
                "live_written_atomically": True,
                "result_written_atomically": True,
                "overwrite_refused": True,
            },
            "artifacts": {
                "preflight_sha256": preflight_sha,
                "native_binary_sha256": target.sha256_path(target.NATIVE_BINARY),
                "native_source_sha256": target.sha256_path(target.NATIVE_SOURCE),
                "executor_sha256": target.sha256_path(Path(__file__)),
                "cnf_sha256": target.CNF_SHA256,
                "transcript_sha256": target.sha256_bytes(process.stdout),
                "stderr_sha256": target.sha256_bytes(process.stderr),
                "injected_clause_sha256": target.M244_CLAUSE_SHA256,
                "query_clause_sha256": target.M242_CLAUSE_SHA256,
                "returned_core_clause_sha256": outcome["direct_clause_sha256"],
            },
            "claim_boundary": {
                "target_or_reveal_consumed": False,
                "live_pid_74006_touched_or_signaled": False,
                "status0_is_telemetry_only": outcome["status"] == 0,
                "new_exact_gain_claimed": outcome["status"] == 20,
                "key_recovery_claimed": False,
                "sat_requires_later_independent_public_eight_block_verification": (
                    outcome["status"] == 10
                ),
            },
            "preflight_scientific_payload_sha256": envelope[
                "scientific_payload_sha256"
            ],
        }
        target.atomic_create(target.FINAL_RESULT, target.canonical(result) + b"\n")
        return result
    finally:
        RUN_LOCK.unlink(missing_ok=True)
        target.fsync_directory(RUN_LOCK.parent)


def main() -> int:
    result = execute()
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
