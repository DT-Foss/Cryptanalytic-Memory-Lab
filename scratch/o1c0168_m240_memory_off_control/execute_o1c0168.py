#!/usr/bin/env python3
"""Run the sealed O1C-0168 matched M240 memory-off control."""

from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO, Mapping, Sequence

import o1c0168_preflight as target


MAXIMUM_LINE_BYTES = 1 << 20
RESULT_SCHEMA = "o1c0168-m240-memory-off-control-result-v1"


class ExecutionError(RuntimeError):
    """A preflight, protocol, path, or receipt-match invariant differs."""


@dataclass(frozen=True, slots=True)
class RuntimePaths:
    live: Path
    commands: Path
    acks: Path
    stderr: Path
    result: Path
    pid_manifest: Path
    private_order: Path
    private_metadata: Path
    run_lock: Path


@dataclass(frozen=True, slots=True)
class ArchivedSnapshot:
    header: Mapping[str, object]
    receipts: tuple[Mapping[str, object], ...]
    footer: Mapping[str, object]
    audit: Mapping[str, object]


def default_paths() -> RuntimePaths:
    return RuntimePaths(
        live=target.LIVE_RESULT,
        commands=target.COMMAND_LOG,
        acks=target.ACK_LOG,
        stderr=target.STDERR_RESULT,
        result=target.FINAL_RESULT,
        pid_manifest=target.PID_MANIFEST,
        private_order=target.PRIVATE_ORDER,
        private_metadata=target.PRIVATE_METADATA,
        run_lock=target.RUN_LOCK,
    )


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ExecutionError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ExecutionError(f"{label} is not an integer >= {minimum}")
    return value


def require_contained(path: Path) -> None:
    try:
        path.resolve().relative_to(target.HERE.resolve())
    except ValueError as exc:
        raise ExecutionError(f"runtime path escapes O1C0168 workspace: {path}") from exc


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_create(path: Path, payload: bytes, mode: int = 0o600) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        fsync_directory(path.parent)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def append_fsync(path: Path, payload: bytes) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        offset = 0
        while offset < len(payload):
            written = os.write(descriptor, payload[offset:])
            if written <= 0:
                raise ExecutionError(f"append made no progress: {path}")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def strict_json(path: Path, label: str) -> Mapping[str, object]:
    try:
        raw = path.read_bytes()
        parsed = json.loads(raw)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ExecutionError(f"{label} is unavailable or invalid") from exc
    if raw != target.canonical(parsed) + b"\n":
        raise ExecutionError(f"{label} is not canonical JSON")
    return object_(parsed, label)


def valid_recorded_at(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        recorded_at = datetime.fromisoformat(value)
    except ValueError:
        return False
    return recorded_at.tzinfo is not None and recorded_at.utcoffset() is not None


def parse_raw_json(raw: bytes, label: str) -> Mapping[str, object]:
    if not raw or len(raw) > MAXIMUM_LINE_BYTES or not raw.endswith(b"\n"):
        raise ExecutionError(f"{label} is absent, oversized, or incomplete")
    try:
        return object_(json.loads(raw), label)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ExecutionError(f"{label} is not JSON") from exc


def read_preserve(
    stream: IO[bytes], live_path: Path, label: str
) -> tuple[bytes, Mapping[str, object]]:
    raw = stream.readline(MAXIMUM_LINE_BYTES + 1)
    if raw:
        append_fsync(live_path, raw)
    return raw, parse_raw_json(raw, label)


def scientific_receipt_view(receipt: Mapping[str, object]) -> dict[str, object]:
    return target.scientific_receipt_view(receipt)


def runtime_metadata_payload() -> bytes:
    return target.canonical(target.private_metadata_object()) + b"\n"


def frozen_selector_payload() -> bytes:
    path = target.O1C0161_FROZEN_ORDER
    if not path.is_file() or path.is_symlink():
        raise ExecutionError("frozen selector order is absent or not regular")
    payload = path.read_bytes()
    if target.sha256_bytes(payload) != target.FROZEN_SELECTOR_ORDER_SHA256:
        raise ExecutionError("frozen selector order changed at execution boundary")
    return payload


def reserve_outputs(paths: RuntimePaths, order_payload: bytes) -> None:
    protected = tuple(
        getattr(paths, field) for field in paths.__dataclass_fields__  # pyright: ignore[reportAttributeAccessIssue]
    )
    for path in protected:
        require_contained(path)
    existing = [str(path) for path in protected if path.exists() or path.is_symlink()]
    if existing:
        raise ExecutionError(
            "refusing overwrite or duplicate O1C-0168 execution: " + ", ".join(existing)
        )
    atomic_create(
        paths.run_lock,
        target.canonical(
            {
                "schema": "o1c0168-m240-memory-off-control-running-lock-v1",
                "controller_pid": os.getpid(),
                "created_at": now(),
            }
        )
        + b"\n",
        0o444,
    )
    for path in (paths.live, paths.commands, paths.acks, paths.stderr):
        atomic_create(path, b"", 0o600)
    atomic_create(paths.private_order, order_payload, 0o444)
    atomic_create(paths.private_metadata, runtime_metadata_payload(), 0o444)


def _validate_artifact_group(payload: Mapping[str, object], group_name: str) -> None:
    group = object_(payload.get(group_name), group_name)
    for name, raw_artifact in group.items():
        artifact = object_(raw_artifact, f"{group_name} {name}")
        relative = artifact.get("path")
        if not isinstance(relative, str):
            raise ExecutionError(f"sealed artifact path differs: {name}")
        path = target.ROOT / relative
        if (
            not path.is_file()
            or path.is_symlink()
            or path.stat().st_size != artifact.get("bytes")
            or target.sha256_path(path) != artifact.get("sha256")
        ):
            raise ExecutionError(f"sealed artifact differs: {name}")


def archived_snapshot_from_payload(
    archived_target: Mapping[str, object],
) -> ArchivedSnapshot:
    trajectory = object_(
        archived_target.get("o1c0161_trajectory"), "archived trajectory"
    )
    header = object_(trajectory.get("header"), "archived trajectory header")
    raw_receipts = trajectory.get("receipts")
    if not isinstance(raw_receipts, list):
        raise ExecutionError("archived trajectory receipts are not a list")
    receipts = tuple(
        object_(receipt, f"archived trajectory receipt {index}")
        for index, receipt in enumerate(raw_receipts)
    )
    footer = object_(trajectory.get("footer"), "archived trajectory footer")
    try:
        audit = target.audit_archived_trajectory(header, receipts, footer)
    except target.PreflightError as exc:
        raise ExecutionError("archived trajectory audit failed") from exc
    sealed_audit = object_(
        archived_target.get("o1c0161_trajectory_audit"),
        "sealed archived trajectory audit",
    )
    if target.canonical(sealed_audit) != target.canonical(audit):
        raise ExecutionError("sealed archived trajectory audit differs")
    if (
        target.canonical(archived_target.get("o1c0161_attempt0_receipt"))
        != target.canonical(receipts[0])
        or target.canonical(archived_target.get("o1c0161_hot_receipt"))
        != target.canonical(receipts[-1])
        or target.canonical(archived_target.get("o1c0161_footer"))
        != target.canonical(footer)
    ):
        raise ExecutionError("archived endpoint snapshots differ from trajectory")
    return ArchivedSnapshot(header, receipts, footer, sealed_audit)


def load_preflight() -> tuple[
    Mapping[str, object], Mapping[str, object], list[str], ArchivedSnapshot
]:
    envelope = strict_json(target.PREFLIGHT_RESULT, "O1C-0168 preflight")
    payload = object_(envelope.get("scientific_payload"), "scientific payload")
    payload_sha256 = target.sha256_bytes(target.canonical(payload))
    if (
        frozenset(envelope)
        != frozenset(
            {
                "schema",
                "attempt_id",
                "recorded_at",
                "decision",
                "classification",
                "scientific_payload_sha256",
                "scientific_payload",
            }
        )
        or envelope.get("schema")
        != "o1c0168-m240-memory-off-control-preflight-envelope-v1"
        or envelope.get("attempt_id") != target.ATTEMPT_ID
        or envelope.get("decision") != "GO"
        or envelope.get("classification")
        != "PREPARE_MATCHED_M240_MEMORY_OFF_CONTROL"
        or not valid_recorded_at(envelope.get("recorded_at"))
        or payload.get("attempt_id") != target.ATTEMPT_ID
        or payload_sha256 != envelope.get("scientific_payload_sha256")
    ):
        raise ExecutionError("O1C-0168 preflight envelope differs")
    expected_payload = target.build_payload()
    if target.canonical(payload) != target.canonical(expected_payload):
        raise ExecutionError("O1C-0168 scientific payload differs")
    query = object_(payload.get("query"), "query")
    selector = object_(payload.get("selector"), "selector")
    if (
        query.get("injected_exact_clause_sha256") != target.PARENT_M242_CLAUSE_SHA256
        or query.get("attempted_drop_mask_hex") != target.DROP_MASK_HEX
        or query.get("query_mask_hex") != target.M240_MASK_HEX
        or query.get("maximum_queries") != target.EXECUTOR_SCIENTIFIC_QUERY_CAP
        or query.get("native_capacity") != target.NATIVE_QUERY_CAPACITY
        or query.get("executor_scientific_query_cap")
        != target.EXECUTOR_SCIENTIFIC_QUERY_CAP
        or query.get("seed") != 0
        or selector.get("frozen_source_sha256") != target.FROZEN_SELECTOR_ORDER_SHA256
        or object_(selector.get("initial_metadata"), "initial metadata").get(
            "generation"
        )
        != target.INITIAL_SELECTOR_GENERATION
    ):
        raise ExecutionError("O1C-0168 query or selector contract differs")
    for group_name in ("implementation", "sealed_dependencies"):
        _validate_artifact_group(payload, group_name)
    archived_target = object_(
        payload.get("archived_match_target"), "archived match target"
    )
    archived_snapshot = archived_snapshot_from_payload(archived_target)
    launch = object_(payload.get("launch"), "launch")
    raw_argv = launch.get("semantic_argv")
    if (
        not isinstance(raw_argv, list)
        or any(not isinstance(item, str) for item in raw_argv)
        or raw_argv != target.semantic_argv()
        or launch.get("native_capacity") != target.NATIVE_QUERY_CAPACITY
        or launch.get("executor_scientific_query_cap")
        != target.EXECUTOR_SCIENTIFIC_QUERY_CAP
        or launch.get("single_fresh_query_budget")
        != target.EXECUTOR_SCIENTIFIC_QUERY_CAP
        or launch.get("scientific_wall_timeout_seconds") is not None
    ):
        raise ExecutionError("sealed launch contract differs")
    return envelope, payload, list(raw_argv), archived_snapshot


def absolute_command(semantic_argv: Sequence[str]) -> list[str]:
    command = list(semantic_argv)
    command[0] = str(target.ROOT / command[0])
    for option in ("--cnf", "--feed-order", "--live-order", "--order-metadata"):
        index = command.index(option) + 1
        command[index] = str(target.ROOT / command[index])
    return command


def validate_header(header: Mapping[str, object], native_pid: int) -> target.controller.ExplicitMaskController:
    if (
        header.get("schema") != target.controller.HEADER_SCHEMA
        or header.get("native_pid") != native_pid
        or header.get("cadical_version") != "3.0.0"
        or integer(header.get("variables"), "variables", 256) < 256
        or header.get("key_variables") != 256
        or header.get("candidate_hex") != target.CANDIDATE_HEX
        or header.get("initial_mask_hex") != target.PARENT_M242_MASK_HEX
        or header.get("initial_width") != 242
        or header.get("active_generation") != 0
        or header.get("feed_order_sha256") != target.FEED_ORDER_SHA256
        or header.get("initial_selector_generation") != target.INITIAL_SELECTOR_GENERATION
        or header.get("initial_selector_order_sha256")
        != target.FROZEN_SELECTOR_ORDER_SHA256
        or header.get("injected_clause_sha256") != target.PARENT_M242_CLAUSE_SHA256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != target.NATIVE_QUERY_CAPACITY
        or header.get("seed") != 0
        or header.get("command_schema") != target.controller.COMMAND_SCHEMA
        or header.get("receipt_schema") != target.controller.RECEIPT_SCHEMA
        or header.get("target_or_reveal_consumed") is not False
        or header.get("scientific_timeout") is not None
    ):
        raise ExecutionError("native header contract differs")
    try:
        return target.controller.ExplicitMaskController(header)
    except target.controller.ControllerError as exc:
        raise ExecutionError("controller rejected native header") from exc


def validate_footer(
    footer: Mapping[str, object],
    *,
    native_pid: int,
    state: target.controller.ExplicitMaskController,
    receipt: Mapping[str, object],
) -> None:
    status = receipt.get("status")
    expected_sat = 1 if status == 10 else 0
    expected_unsat = 1 if status == 20 else 0
    expected_unknown = 1 if status == 0 else 0
    expected_adopted = 1 if receipt.get("adopted_core") is True else 0
    if (
        footer.get("schema") != target.controller.FOOTER_SCHEMA
        or footer.get("native_pid") != native_pid
        or footer.get("append_only") is not True
        or footer.get("explicit_terminal") is not True
        or footer.get("terminal_reason") != "controller_stop"
        or footer.get("terminal_detail") != "single_cold_control_stop"
        or footer.get("initial_width") != 242
        or footer.get("query_count") != 1
        or footer.get("next_sequence") != 2
        or footer.get("active_generation") != state.active_generation
        or footer.get("final_active_mask_hex") != state.active.hex()
        or footer.get("final_width")
        != target.controller.mask_width(state.active.hex(), "final active")
        or footer.get("total_conflicts") != receipt.get("cumulative_conflicts")
        or footer.get("total_decisions") != receipt.get("cumulative_decisions")
        or footer.get("total_propagations") != receipt.get("cumulative_propagations")
        or footer.get("sat_count") != expected_sat
        or footer.get("unsat_count") != expected_unsat
        or footer.get("unknown_count") != expected_unknown
        or footer.get("adopted_core_count") != expected_adopted
        or footer.get("injected_clause_sha256") != target.PARENT_M242_CLAUSE_SHA256
    ):
        raise ExecutionError("native footer differs")


def pid_manifest(native_pid: int, semantic_argv: Sequence[str]) -> dict[str, object]:
    return {
        "schema": "o1c0168-m240-memory-off-control-pid-v1",
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": now(),
        "controller_pid": os.getpid(),
        "native_pid": native_pid,
        "scientific_wall_timeout_seconds": None,
        "semantic_argv": list(semantic_argv),
    }


def command_payload(state: target.controller.ExplicitMaskController) -> bytes:
    if state.query_count >= target.EXECUTOR_SCIENTIFIC_QUERY_CAP:
        raise ExecutionError("executor scientific query cap reached")
    if state.query_count != 0 or state.next_sequence != 0:
        raise ExecutionError("first scientific command boundary differs")
    try:
        command, payload = state.query_command(
            target.DROP_MASK_HEX,
            command_id="O1C0161_M240_000",
            policy_label="resident_same_query_compounding",
            context_label="m240_p225_p246",
            phase="motif",
            retry_prior_status0=False,
        )
    except target.controller.ControllerError as exc:
        raise ExecutionError("controller refused matched cold query command") from exc
    if (
        command.get("command") != "query"
        or command.get("sequence") != 0
        or command.get("previous_receipt_sequence") is not None
        or command.get("attempted_count") != 0
    ):
        raise ExecutionError("scientific Command0 contract differs")
    return payload


def send_command(process: subprocess.Popen[bytes], path: Path, payload: bytes) -> None:
    append_fsync(path, payload)
    if process.stdin is None:
        raise ExecutionError("native stdin pipe is absent")
    try:
        process.stdin.write(payload)
        process.stdin.flush()
    except (BrokenPipeError, OSError) as exc:
        raise ExecutionError("native command pipe failed after persistence") from exc


def publish_final_ack(
    state: target.controller.ExplicitMaskController,
    paths: RuntimePaths,
    receipt_sequence: int,
) -> Mapping[str, object]:
    if (
        receipt_sequence != 0
        or state.query_count != target.EXECUTOR_SCIENTIFIC_QUERY_CAP
        or state.next_sequence != 1
    ):
        raise ExecutionError("final Receipt0 ACK boundary differs")
    generation = state.selector_generation + 1
    order_descriptor = os.open(paths.private_order, os.O_RDONLY)
    try:
        os.fsync(order_descriptor)
    finally:
        os.close(order_descriptor)
    metadata = {
        "schema": target.SELECTOR_SCHEMA,
        "generation": generation,
        "order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
    }
    temporary = paths.private_metadata.parent / (
        f".{paths.private_metadata.name}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    )
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o444,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(target.canonical(metadata) + b"\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, paths.private_metadata)
        fsync_directory(paths.private_metadata.parent)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    try:
        controller_ack = state.acknowledge_receipt(
            receipt_sequence,
            generation,
            target.FROZEN_SELECTOR_ORDER_SHA256,
        )
    except target.controller.ControllerError as exc:
        raise ExecutionError("controller rejected the final selector ACK") from exc
    ack = {
        "schema": "o1c0168-m240-memory-off-control-ack-v1",
        "recorded_at": now(),
        "receipt_sequence": receipt_sequence,
        "receipt_fsynced_before_ingest": True,
        "receipt_ingested": True,
        "metadata_fsynced_before_ACK": True,
        "ACK_fsynced_before_next_command": True,
        "selector_generation": generation,
        "selector_order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
        "order_changed": controller_ack.get("order_changed"),
        "controller_ack": controller_ack,
    }
    append_fsync(paths.acks, target.canonical(ack) + b"\n")
    return ack


def graceful_stop(
    process: subprocess.Popen[bytes],
    state: target.controller.ExplicitMaskController,
    paths: RuntimePaths,
) -> Mapping[str, object]:
    if (
        state.query_count != target.EXECUTOR_SCIENTIFIC_QUERY_CAP
        or state.next_sequence != 1
    ):
        raise ExecutionError("executor terminal query boundary differs")
    try:
        payload = state.stop_command("single_cold_control_stop")
    except target.controller.ControllerError as exc:
        raise ExecutionError("controller refused terminal stop") from exc
    try:
        stop = object_(json.loads(payload), "terminal stop command")
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ExecutionError("terminal stop command is invalid") from exc
    if stop.get("command") != "stop" or stop.get("sequence") != 1:
        raise ExecutionError("durable STOP1 contract differs")
    send_command(process, paths.commands, payload)
    if process.stdout is None:
        raise ExecutionError("native stdout pipe is absent")
    _raw, footer = read_preserve(process.stdout, paths.live, "native footer")
    if process.stdin is not None:
        process.stdin.close()
    return footer


def drain_after_failure(process: subprocess.Popen[bytes], live_path: Path) -> None:
    if process.stdin is not None and not process.stdin.closed:
        try:
            process.stdin.close()
        except OSError:
            pass
    if process.stdout is not None and not process.stdout.closed:
        while raw := process.stdout.readline(MAXIMUM_LINE_BYTES + 1):
            append_fsync(live_path, raw)
        process.stdout.close()
    process.wait()


def compare_receipts(
    observed: Mapping[str, object], archived_snapshot: ArchivedSnapshot
) -> tuple[bool, dict[str, object]]:
    try:
        current_audit = target.audit_archived_trajectory(
            archived_snapshot.header,
            archived_snapshot.receipts,
            archived_snapshot.footer,
        )
    except target.PreflightError as exc:
        raise ExecutionError("in-memory archived trajectory audit failed") from exc
    if target.canonical(current_audit) != target.canonical(archived_snapshot.audit):
        raise ExecutionError("in-memory archived trajectory audit differs")
    archived = archived_snapshot.receipts[0]
    hot = archived_snapshot.receipts[-1]
    archived_view = scientific_receipt_view(archived)
    observed_view = scientific_receipt_view(observed)
    mismatches: list[str] = []
    for key in sorted(set(archived_view) | set(observed_view)):
        if (
            key not in archived_view
            or key not in observed_view
            or target.canonical(archived_view[key])
            != target.canonical(observed_view[key])
        ):
            mismatches.append(key)
    archived_canonical = target.canonical(archived_view)
    observed_canonical = target.canonical(observed_view)
    matched = archived_canonical == observed_canonical
    if matched != (not mismatches):
        raise ExecutionError("receipt mismatch accounting differs")
    return matched, {
        "excluded_fields": list(target.MATCH_EXCLUDED_FIELDS),
        "archived_scientific_receipt_sha256": target.sha256_bytes(
            archived_canonical
        ),
        "observed_scientific_receipt_sha256": target.sha256_bytes(
            observed_canonical
        ),
        "mismatch_fields": mismatches,
        "archived_attempt0_receipt": dict(archived),
        "observed_attempt0_receipt": dict(observed),
        "archived_hot_receipt": dict(hot),
        "archived_trajectory_audit": current_audit,
    }


def result_document(
    *,
    preflight_payload_sha256: str,
    semantic_argv: Sequence[str],
    header: Mapping[str, object],
    receipt: Mapping[str, object],
    footer: Mapping[str, object],
    comparison: Mapping[str, object],
    matched: bool,
    paths: RuntimePaths,
    elapsed_us: int,
) -> dict[str, object]:
    hot = object_(comparison["archived_hot_receipt"], "archived hot receipt")
    trajectory_audit = object_(
        comparison["archived_trajectory_audit"], "archived trajectory audit"
    )
    if (
        trajectory_audit.get("validated") is not True
        or target.canonical(trajectory_audit.get("receipt_count"))
        != target.canonical(107)
        or target.canonical(trajectory_audit.get("status0_prefix_count"))
        != target.canonical(106)
        or target.canonical(trajectory_audit.get("status20_terminal_index"))
        != target.canonical(106)
    ):
        raise ExecutionError("archived trajectory is not audited")
    result: dict[str, object] = {
        "schema": RESULT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": now(),
        "classification": (
            "DETERMINISTIC_MATCHED_COLD_R0_CONTROL"
            if matched
            else "DETERMINISTIC_COLD_R0_MISMATCH"
        ),
        "status": receipt.get("status"),
        "native_header": dict(header),
        "native_receipt": dict(receipt),
        "native_footer": dict(footer),
        "comparison": dict(comparison),
        "execution": {
            "scientific_query_count": target.EXECUTOR_SCIENTIFIC_QUERY_CAP,
            "semantic_argv": list(semantic_argv),
            "single_fresh_process": True,
            "archive_snapshot_validated_before_native_start": True,
            "native_capacity": target.NATIVE_QUERY_CAPACITY,
            "executor_scientific_query_cap": target.EXECUTOR_SCIENTIFIC_QUERY_CAP,
            "single_query_budget": target.EXECUTOR_SCIENTIFIC_QUERY_CAP,
            "terminal_protocol": {
                "query_command_sequence": 0,
                "receipt_sequence": 0,
                "final_ack_receipt_sequence": 0,
                "stop_command_sequence": 1,
                "footer_query_count": footer.get("query_count"),
                "footer_next_sequence": footer.get("next_sequence"),
            },
            "scientific_wall_timeout_seconds": None,
            "wall_microseconds_total": elapsed_us,
        },
        "artifacts": {
            "preflight_scientific_payload_sha256": preflight_payload_sha256,
            "live_sha256": target.sha256_path(paths.live),
            "commands_sha256": target.sha256_path(paths.commands),
            "acks_sha256": target.sha256_path(paths.acks),
            "stderr_sha256": target.sha256_path(paths.stderr),
            "pid_manifest_sha256": target.sha256_path(paths.pid_manifest),
            "private_order_sha256": target.sha256_path(paths.private_order),
            "private_metadata_sha256": target.sha256_path(paths.private_metadata),
        },
        "claim_boundary": {
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
            "query_generalization_claimed": False,
            "cold_control_reuses_o1c0161_process": False,
            "equal_total_budget_causal_bridge_claimed": matched,
            "archived_trajectory_audited": True,
        },
    }
    if matched:
        result["matched_control_capsule"] = {
            "archived_resident_hot_endpoint": {
                "attempt_index": 106,
                "status": hot["status"],
                "result_core_mask_hex": hot["result_core_mask_hex"],
                "result_core_width": hot["result_core_width"],
                "query_mask_hex": hot["query_mask_hex"],
                "query_width": hot["query_width"],
            },
            "equal_total_budget_causal_geometry": {
                "exact_query_identity_only": True,
                "generalizes_beyond_this_query": False,
                "fresh_control_queries": 1,
                "fresh_restart_template_represented": trajectory_audit[
                    "receipt_count"
                ],
                "resident_queries_to_hot_status20": 107,
                "resident_hot_status20_attempt_index": 106,
                "archived_trajectory_sha256": trajectory_audit[
                    "trajectory_sha256"
                ],
                "statement": (
                    "The fresh O1C-0168 control reproduced the archived O1C-0161 "
                    "attempt0 scientific receipt exactly except native_pid and "
                    "wall_microseconds under the same frozen executable, seed, "
                    "formula, parent clause, drop mask, and selector-order "
                    "contract. That permits one fresh replay to stand in for any "
                    "cold restart of this exact M240 identity. The archived "
                    "resident comparator reached status20 on query 107 in one PID."
                ),
            },
        }
    return result


def drive_process(
    process: subprocess.Popen[bytes],
    *,
    paths: RuntimePaths,
    semantic_argv: Sequence[str],
    archived_snapshot: ArchivedSnapshot,
    preflight_payload_sha256: str,
    started_monotonic: float,
) -> Mapping[str, object]:
    try:
        if process.stdout is None:
            raise ExecutionError("native stdout pipe is absent")
        _raw, header = read_preserve(process.stdout, paths.live, "native header")
        state = validate_header(header, process.pid)
        atomic_create(
            paths.pid_manifest,
            target.canonical(pid_manifest(process.pid, semantic_argv)) + b"\n",
            0o444,
        )
        send_command(process, paths.commands, command_payload(state))
        raw_receipt, receipt = read_preserve(process.stdout, paths.live, "native receipt")
        if receipt.get("command_sequence") != 0:
            raise ExecutionError("scientific Receipt0 contract differs")
        try:
            state.ingest_receipt(raw_receipt)
        except target.controller.ControllerError as exc:
            raise ExecutionError("controller rejected native receipt") from exc
        publish_final_ack(
            state, paths, integer(receipt.get("command_sequence"), "sequence")
        )
        footer = graceful_stop(process, state, paths)
        validate_footer(footer, native_pid=process.pid, state=state, receipt=receipt)
        return_code = process.wait()
        if process.stdout is not None:
            process.stdout.close()
        if return_code != 0:
            raise ExecutionError(f"native process exited {return_code}")
        if paths.stderr.stat().st_size:
            raise ExecutionError("native process emitted unexpected stderr")
        matched, comparison = compare_receipts(receipt, archived_snapshot)
        return result_document(
            preflight_payload_sha256=preflight_payload_sha256,
            semantic_argv=semantic_argv,
            header=header,
            receipt=receipt,
            footer=footer,
            comparison=comparison,
            matched=matched,
            paths=paths,
            elapsed_us=int((time.monotonic() - started_monotonic) * 1_000_000),
        )
    except BaseException:
        drain_after_failure(process, paths.live)
        raise


def execute(*, paths: RuntimePaths | None = None) -> Mapping[str, object]:
    envelope, _payload, semantic_argv, archived_snapshot = load_preflight()
    runtime = default_paths() if paths is None else paths
    reserve_outputs(runtime, frozen_selector_payload())
    started = time.monotonic()
    try:
        with runtime.stderr.open("ab", buffering=0) as stderr:
            process = subprocess.Popen(
                absolute_command(semantic_argv),
                cwd=target.ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr,
            )
            result = drive_process(
                process,
                paths=runtime,
                semantic_argv=semantic_argv,
                archived_snapshot=archived_snapshot,
                preflight_payload_sha256=str(envelope["scientific_payload_sha256"]),
                started_monotonic=started,
            )
        atomic_create(runtime.result, target.canonical(result) + b"\n", 0o444)
        return result
    finally:
        runtime.run_lock.unlink(missing_ok=True)
        fsync_directory(runtime.run_lock.parent)


def main() -> int:
    result = execute()
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
