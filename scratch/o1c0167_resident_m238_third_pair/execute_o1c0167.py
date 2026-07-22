#!/usr/bin/env python3
"""Run the sealed O1C-0167 third-pair M238 cold-successor experiment."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO, Callable, Mapping, Sequence

import o1c0167_preflight as target


MAXIMUM_LINE_BYTES = 1 << 20
ACK_SCHEMA = "o1c0167-resident-m238-third-pair-selector-ack-v1"
CHECKPOINT_SCHEMA = "o1c0167-resident-m238-third-pair-checkpoint-v1"
RESULT_SCHEMA = "o1c0167-resident-m238-third-pair-result-v1"


class ExecutionError(RuntimeError):
    """A preflight, process, causal protocol, or terminal invariant differs."""


@dataclass(frozen=True, slots=True)
class RuntimePaths:
    live: Path
    commands: Path
    acks: Path
    stderr: Path
    checkpoint: Path
    result: Path
    pid_manifest: Path
    private_order: Path
    private_metadata: Path
    run_lock: Path


def default_paths() -> RuntimePaths:
    return RuntimePaths(
        live=target.LIVE_RESULT,
        commands=target.COMMAND_LOG,
        acks=target.ACK_LOG,
        stderr=target.STDERR_RESULT,
        checkpoint=target.CHECKPOINT_RESULT,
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


def validate_fresh_process_pid(
    native_pid: int, o1c0166_recorded_pids: Sequence[int]
) -> tuple[int, int]:
    """Keep the compatibility PID claim literal without redefining process freshness."""
    current_pid = integer(native_pid, "fresh native PID", 1)
    predecessor_pids = tuple(
        integer(pid, f"O1C-0166 recorded PID {index}", 1)
        for index, pid in enumerate(o1c0166_recorded_pids)
    )
    if len(predecessor_pids) != 2 or len(set(predecessor_pids)) != 2:
        raise ExecutionError("O1C-0166 recorded PID identity differs")
    if current_pid in predecessor_pids:
        raise ExecutionError("fresh native PID reuses an O1C-0166 recorded PID")
    return predecessor_pids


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


def atomic_replace(path: Path, payload: bytes, mode: int = 0o444) -> None:
    if path.is_symlink():
        raise ExecutionError(f"atomic destination is a symlink: {path}")
    temporary = path.parent / f".{path.name}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        fsync_directory(path.parent)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def append_fsync(path: Path, payload: bytes) -> None:
    if not payload:
        return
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
    # Paid native bytes reach durable append-only storage before parsing or any
    # schema, status, receipt, or semantic validation.
    if raw:
        append_fsync(live_path, raw)
    return raw, parse_raw_json(raw, label)


def sample_rss_bytes(pid: int) -> int:
    process = subprocess.run(
        ["/bin/ps", "-o", "rss=", "-p", str(pid)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if process.returncode != 0:
        return 0
    try:
        kibibytes = int(process.stdout.strip())
    except ValueError:
        return 0
    return max(0, kibibytes) * 1024


def selector_metadata(generation: int) -> dict[str, object]:
    return {
        "schema": target.SELECTOR_SCHEMA,
        "generation": generation,
        "order_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
    }


def frozen_selector_payload() -> bytes:
    """Read and validate the sole selector source allowed at execution time."""
    path = target.FROZEN_SELECTOR_ORDER
    if not path.is_file() or path.is_symlink():
        raise ExecutionError("frozen selector source is absent or not a regular file")
    payload = path.read_bytes()
    if target.sha256_bytes(payload) != target.FROZEN_SELECTOR_ORDER_SHA256:
        raise ExecutionError("frozen selector source changed at execution boundary")
    return payload


def reserve_outputs(paths: RuntimePaths, order_payload: bytes) -> None:
    protected = tuple(getattr(paths, field) for field in paths.__dataclass_fields__)
    existing = [str(path) for path in protected if path.exists() or path.is_symlink()]
    if existing:
        raise ExecutionError(
            "refusing overwrite or duplicate O1C-0167 execution: " + ", ".join(existing)
        )
    atomic_create(
        paths.run_lock,
        target.canonical(
            {
                "schema": "o1c0167-resident-m238-third-pair-running-lock-v1",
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
    atomic_create(
        paths.private_metadata,
        target.canonical(selector_metadata(target.INITIAL_SELECTOR_GENERATION)) + b"\n",
        0o444,
    )


def _validate_artifact_group(payload: Mapping[str, object], group_name: str) -> None:
    group = object_(payload.get(group_name), group_name)
    if not group:
        raise ExecutionError(f"sealed artifact group is empty: {group_name}")
    for name, raw_artifact in group.items():
        artifact = object_(raw_artifact, f"{group_name} {name}")
        relative = artifact.get("path")
        if not isinstance(relative, str):
            raise ExecutionError(f"sealed artifact path differs: {name}")
        path = target.ROOT / relative
        try:
            path.resolve().relative_to(target.ROOT.resolve())
        except ValueError as exc:
            raise ExecutionError(f"sealed artifact escapes repository: {name}") from exc
        if (
            not path.is_file()
            or path.is_symlink()
            or path.stat().st_size != artifact.get("bytes")
            or target.sha256_path(path) != artifact.get("sha256")
        ):
            raise ExecutionError(f"sealed artifact differs: {name}")


def load_preflight() -> tuple[Mapping[str, object], Mapping[str, object], list[str]]:
    envelope = strict_json(target.PREFLIGHT_RESULT, "O1C-0167 preflight")
    payload = object_(envelope.get("scientific_payload"), "scientific payload")
    query = object_(payload.get("query"), "query")
    selector = object_(payload.get("selector"), "selector")
    payload_sha256 = target.sha256_bytes(target.canonical(payload))
    if (
        envelope.get("schema")
        != "o1c0167-resident-m238-third-pair-preflight-envelope-v1"
        or envelope.get("attempt_id") != target.ATTEMPT_ID
        or envelope.get("decision") != "GO"
        or payload.get("attempt_id") != target.ATTEMPT_ID
        or payload.get("decision") != "GO"
        or payload.get("classification") != "GO_THIRD_PAIR_M238_COLD_SUCCESSOR"
        or payload_sha256 != envelope.get("scientific_payload_sha256")
        or query.get("injected_exact_clause_mask_hex") != target.PARENT_M240_MASK_HEX
        or query.get("injected_exact_clause_sha256") != target.PARENT_M240_CLAUSE_SHA256
        or query.get("attempted_drop_variables") != list(target.DROP_VARIABLES)
        or query.get("attempted_drop_mask_hex") != target.DROP_MASK_HEX
        or query.get("query_mask_hex") != target.M238_MASK_HEX
        or query.get("query_width") != 238
        or query.get("query_clause_sha256") != target.M238_CLAUSE_SHA256
        or query.get("conflict_limit_per_attempt") != 4096
        or query.get("maximum_attempts") != target.MAX_ATTEMPTS
        or selector.get("initial_order_sha256") != target.FROZEN_SELECTOR_ORDER_SHA256
        or object_(selector.get("initial_metadata"), "initial metadata").get(
            "generation"
        )
        != target.INITIAL_SELECTOR_GENERATION
    ):
        raise ExecutionError("O1C-0167 reconstructed preflight differs")
    try:
        reconstructed_payload = target.build_payload()
    except target.PreflightError as exc:
        raise ExecutionError("O1C-0167 launch payload no longer reconstructs") from exc
    if target.canonical(payload) != target.canonical(reconstructed_payload):
        raise ExecutionError("sealed O1C-0167 scientific payload differs")
    for group_name in ("implementation", "sealed_dependencies"):
        _validate_artifact_group(payload, group_name)
    direct = object_(payload.get("direct_continuation"), "direct continuation")
    parent = object_(direct.get("parent"), "PROVEN M240 parent")
    recorded_parent = object_(parent.get("result"), "PROVEN M240 parent artifact")
    try:
        current_parent = target.validate_proven_m240_parent()
    except target.PreflightError as exc:
        raise ExecutionError("PROVEN M240 parent no longer validates") from exc
    if recorded_parent != object_(
        current_parent.get("result"), "current parent result"
    ):
        raise ExecutionError("sealed PROVEN M240 parent identity differs")
    gate = object_(payload.get("o1c0166_terminal_gate"), "O1C-0166 terminal gate")
    recorded_gate = object_(gate.get("result"), "O1C-0166 terminal result")
    try:
        current_gate = target.validate_o1c0166_terminal_gate()
    except target.PreflightError as exc:
        raise ExecutionError("O1C-0166 terminal gate no longer validates") from exc
    if (
        recorded_gate
        != object_(current_gate.get("result"), "current O1C-0166 terminal result")
        or gate.get("retained_in_memory_state") is not False
    ):
        raise ExecutionError("sealed O1C-0166 cold-successor gate differs")
    launch = object_(payload.get("launch"), "launch")
    unhashed_launch = dict(launch)
    recorded_launch_hash = unhashed_launch.pop("launch_spec_sha256", None)
    raw_argv = launch.get("semantic_argv")
    if (
        target.sha256_bytes(target.canonical(unhashed_launch)) != recorded_launch_hash
        or not isinstance(raw_argv, list)
        or any(not isinstance(item, str) for item in raw_argv)
        or raw_argv != target.semantic_argv()
        or launch.get("scientific_wall_timeout_seconds") is not None
        or launch.get("controller_max_attempts") != target.MAX_ATTEMPTS
        or launch.get("one_native_pid") is not True
        or launch.get("one_cadical_instance") is not True
        or launch.get("fresh_native_pid_relative_to_o1c0166") is not True
        or launch.get("fresh_process_no_retained_o1c0166_state") is not True
        or launch.get("o1c0166_in_memory_state_retained") is not False
        or launch.get("same_query_every_attempt") != target.M238_MASK_HEX
        or launch.get("same_attempted_drop_every_attempt") != target.DROP_MASK_HEX
    ):
        raise ExecutionError("sealed launch contract differs")
    return envelope, payload, list(raw_argv)


def absolute_command(semantic_argv: Sequence[str]) -> list[str]:
    command = list(semantic_argv)
    if not command:
        raise ExecutionError("sealed semantic argv is empty")
    command[0] = str(target.ROOT / command[0])
    for option in ("--cnf", "--feed-order", "--live-order", "--order-metadata"):
        try:
            index = command.index(option) + 1
            command[index] = str(target.ROOT / command[index])
        except (ValueError, IndexError) as exc:
            raise ExecutionError(f"sealed semantic argv lacks {option}") from exc
    return command


def validate_header(
    header: Mapping[str, object], native_pid: int
) -> target.controller.ExplicitMaskController:
    if (
        header.get("schema") != target.controller.HEADER_SCHEMA
        or header.get("native_pid") != native_pid
        or header.get("cadical_version") != "3.0.0"
        or integer(header.get("variables"), "formula variables", 256) < 256
        or header.get("key_variables") != 256
        or header.get("candidate_hex") != target.CANDIDATE_HEX
        or header.get("initial_mask_hex") != target.PARENT_M240_MASK_HEX
        or header.get("initial_width") != 240
        or header.get("active_generation") != 0
        or header.get("feed_order_sha256") != target.FEED_ORDER_SHA256
        or header.get("initial_selector_generation")
        != target.INITIAL_SELECTOR_GENERATION
        or header.get("initial_selector_order_sha256")
        != target.FROZEN_SELECTOR_ORDER_SHA256
        or header.get("injected_clause_sha256") != target.PARENT_M240_CLAUSE_SHA256
        or header.get("conflict_limit_per_query") != 4096
        or header.get("query_limit") != 512
        or header.get("seed") != 0
        or header.get("command_schema") != target.controller.COMMAND_SCHEMA
        or header.get("receipt_schema") != target.controller.RECEIPT_SCHEMA
        or header.get("scientific_timeout") is not None
        or header.get("target_or_reveal_consumed") is not False
    ):
        raise ExecutionError("native resident header contract differs")
    try:
        return target.controller.ExplicitMaskController(header)
    except target.controller.ControllerError as exc:
        raise ExecutionError("controller rejected the native header") from exc


def validate_model_assumptions(model_hex: object) -> str:
    if (
        not isinstance(model_hex, str)
        or len(model_hex) != 64
        or any(character not in "0123456789abcdef" for character in model_hex)
    ):
        raise ExecutionError("SAT key model encoding differs")
    model = bytes.fromhex(model_hex)
    candidate = bytes.fromhex(target.CANDIDATE_HEX)
    query = bytes.fromhex(target.M238_MASK_HEX)
    if any(
        (left ^ right) & selected
        for left, right, selected in zip(model, candidate, query, strict=True)
    ):
        raise ExecutionError("SAT key model violates the M238 assumptions")
    return model_hex


def verify_public_sat(model_hex: object) -> dict[str, object]:
    model = bytes.fromhex(validate_model_assumptions(model_hex))
    if str(target.ROOT / "scratch") not in sys.path:
        sys.path.insert(0, str(target.ROOT / "scratch"))
    if str(target.ROOT / "src") not in sys.path:
        sys.path.insert(0, str(target.ROOT / "src"))
    import full256_k44_assumption_core_screen as public_source
    from o1_crypto_lab.chacha_trace import chacha20_blocks

    _publication, public = public_source._load_public()  # noqa: SLF001
    recomputed = chacha20_blocks(
        model,
        public.counter_schedule[0],
        public.nonce,
        public.block_count,
    )
    if recomputed != public.output_blocks:
        raise ExecutionError("SAT model failed independent public 8-block ChaCha20")
    return {
        "verification": "PASS",
        "method": "independent public eight-block ChaCha20 recomputation",
        "verified_blocks": public.block_count,
        "public_view_sha256": public.digest(),
        "key_sha256": target.sha256_bytes(model),
        "historical_reveal_read": False,
    }


def validate_cumulative(
    receipt: Mapping[str, object], previous: Mapping[str, int]
) -> dict[str, int]:
    result: dict[str, int] = {}
    for stem in ("conflicts", "decisions", "propagations"):
        delta = integer(receipt.get(f"delta_{stem}"), f"delta {stem}")
        cumulative = integer(receipt.get(f"cumulative_{stem}"), f"cumulative {stem}")
        if cumulative != previous[stem] + delta:
            raise ExecutionError(f"native cumulative {stem} differs")
        result[stem] = cumulative
    return result


def publish_selector_ack(
    state: target.controller.ExplicitMaskController,
    paths: RuntimePaths,
    receipt_sequence: int,
) -> Mapping[str, object]:
    generation = state.selector_generation + 1
    order_descriptor = os.open(paths.private_order, os.O_RDONLY)
    try:
        os.fsync(order_descriptor)
    finally:
        os.close(order_descriptor)
    metadata = selector_metadata(generation)
    atomic_replace(paths.private_metadata, target.canonical(metadata) + b"\n")
    try:
        controller_ack = state.acknowledge_receipt(
            receipt_sequence,
            generation,
            target.FROZEN_SELECTOR_ORDER_SHA256,
        )
    except target.controller.ControllerError as exc:
        raise ExecutionError("controller rejected the advancing selector ACK") from exc
    ack = {
        "schema": ACK_SCHEMA,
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


def checkpoint_document(
    *,
    native_pid: int,
    stage: str,
    attempts: Sequence[Mapping[str, object]],
    state: target.controller.ExplicitMaskController,
    load_wall_microseconds: int,
    peak_rss_bytes: int,
    o1c0166_recorded_pids: Sequence[int],
    terminal: Mapping[str, object] | None = None,
) -> dict[str, object]:
    return {
        "schema": CHECKPOINT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "updated_at": now(),
        "stage": stage,
        "native_pid": native_pid,
        "single_native_pid": True,
        "same_solver_instance": True,
        "fresh_native_pid_relative_to_O1C0166": True,
        "fresh_native_pid_not_equal_to_O1C0166_recorded_pids": True,
        "fresh_process_no_retained_o1c0166_state": True,
        "O1C0166_recorded_pids": list(o1c0166_recorded_pids),
        "O1C0166_in_memory_state_retained": False,
        "attempt_count": len(attempts),
        "attempts": list(attempts),
        "active_generation": state.active_generation,
        "active_mask_hex": state.active.hex(),
        "selector_generation": state.selector_generation,
        "selector_order_sha256": state.selector_order_sha256,
        "load_wall_microseconds": load_wall_microseconds,
        "controller_observed_peak_rss_bytes": peak_rss_bytes,
        "normalizer_state": state.normalizer.describe(),
        "terminal": terminal,
        "scientific_wall_timeout_seconds": None,
        "cross_query_transfer_claimed": False,
    }


def write_checkpoint(path: Path, value: Mapping[str, object]) -> None:
    atomic_replace(path, target.canonical(value) + b"\n")


def command_payload(
    state: target.controller.ExplicitMaskController, attempt_index: int
) -> bytes:
    try:
        _command, payload = state.query_command(
            target.DROP_MASK_HEX,
            command_id=f"O1C0167_M238_{attempt_index:03d}",
            policy_label="third_pair_cold_successor",
            context_label="m238_p200_p18",
            phase="motif",
            retry_prior_status0=attempt_index > 0,
        )
    except target.controller.ControllerError as exc:
        raise ExecutionError(
            "controller refused the next exact same-mask query"
        ) from exc
    return payload


def send_command(process: subprocess.Popen[bytes], path: Path, payload: bytes) -> None:
    append_fsync(path, payload)
    if process.stdin is None:
        raise ExecutionError("native command pipe is absent")
    try:
        process.stdin.write(payload)
        process.stdin.flush()
    except (BrokenPipeError, OSError) as exc:
        raise ExecutionError(
            "native command pipe failed after command persistence"
        ) from exc


def graceful_stop(
    process: subprocess.Popen[bytes],
    state: target.controller.ExplicitMaskController,
    paths: RuntimePaths,
    reason: str,
) -> Mapping[str, object]:
    try:
        payload = state.stop_command(reason)
    except target.controller.ControllerError as exc:
        raise ExecutionError("controller refused terminal stop") from exc
    send_command(process, paths.commands, payload)
    if process.stdout is None:
        raise ExecutionError("native stdout pipe is absent")
    _raw, footer = read_preserve(process.stdout, paths.live, "native footer")
    if process.stdin is not None:
        process.stdin.close()
    return footer


def validate_footer(
    footer: Mapping[str, object],
    *,
    native_pid: int,
    attempts: int,
    expected_detail: str,
    state: target.controller.ExplicitMaskController,
    cumulative: Mapping[str, int],
) -> None:
    if (
        footer.get("schema") != target.controller.FOOTER_SCHEMA
        or footer.get("native_pid") != native_pid
        or footer.get("append_only") is not True
        or footer.get("explicit_terminal") is not True
        or footer.get("terminal_reason") != "controller_stop"
        or footer.get("terminal_detail") != expected_detail
        or footer.get("query_count") != attempts
        or footer.get("next_sequence") != attempts + 1
        or footer.get("active_generation") != state.active_generation
        or footer.get("final_active_mask_hex") != state.active.hex()
        or footer.get("final_width")
        != target.controller.mask_width(state.active.hex(), "final active")
        or footer.get("total_conflicts") != cumulative["conflicts"]
        or footer.get("total_decisions") != cumulative["decisions"]
        or footer.get("total_propagations") != cumulative["propagations"]
        or footer.get("injected_clause_sha256") != target.PARENT_M240_CLAUSE_SHA256
    ):
        raise ExecutionError("native graceful terminal footer differs")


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


def _terminal_for_receipt(
    *,
    status: int,
    attempt_index: int,
    attempts: int,
    receipt: Mapping[str, object],
    sat_verifier: Callable[[object], Mapping[str, object]],
    max_attempts: int,
) -> dict[str, object] | None:
    if status == 20:
        core_hex = receipt.get("result_core_mask_hex")
        if not isinstance(core_hex, str):
            raise ExecutionError("status20 core mask is absent")
        try:
            projection = target.exact_projection(core_hex)
        except Exception as exc:
            raise ExecutionError(
                "status20 exact M238-or-stronger projection failed"
            ) from exc
        return {
            "classification": (
                "THIRD_PAIR_COLD_SUCCESSOR_RESIDENT_EXACT_M238_OR_STRONGER_AFTER_STATUS0_RETRIES"
                if attempt_index > 0
                else "THIRD_PAIR_COLD_SUCCESSOR_DIRECT_EXACT_M238_OR_STRONGER_FIRST_ATTEMPT"
            ),
            "status": 20,
            "attempt_index": attempt_index,
            "attempt_count": attempts,
            "result_core_mask_hex": core_hex,
            "result_core_width": receipt.get("result_core_width"),
            "exact_projection": projection,
            "graceful_stop_reason": "status20_exact_M238_or_stronger_core",
        }
    if status == 10:
        verification = dict(sat_verifier(receipt.get("key_model_hex")))
        if verification.get("verification") != "PASS":
            raise ExecutionError("public SAT verifier did not return PASS")
        return {
            "classification": "THIRD_PAIR_COLD_SUCCESSOR_PUBLIC_8_BLOCK_KEY_RECOVERY",
            "status": 10,
            "attempt_index": attempt_index,
            "attempt_count": attempts,
            "key_model_hex": receipt.get("key_model_hex"),
            "independent_public_verification": verification,
            "graceful_stop_reason": "sat_public_verified",
        }
    if attempts == max_attempts:
        return {
            "classification": f"THIRD_PAIR_COLD_SUCCESSOR_{max_attempts}_ATTEMPTS_STATUS0",
            "status": 0,
            "attempt_index": attempt_index,
            "attempt_count": attempts,
            "new_exact_gain": False,
            "graceful_stop_reason": f"attempt_limit_{max_attempts}_status0",
        }
    return None


def _complete_result(
    *,
    process: subprocess.Popen[bytes],
    paths: RuntimePaths,
    semantic_argv: Sequence[str],
    preflight_payload_sha256: str,
    parent_result_sha256: str,
    o1c0166_terminal_result_sha256: str,
    o1c0166_recorded_pids: Sequence[int],
    started_monotonic: float,
    attempts: Sequence[Mapping[str, object]],
    state: target.controller.ExplicitMaskController,
    terminal: Mapping[str, object],
    cumulative: Mapping[str, int],
    load_wall_microseconds: int,
    peak_rss_bytes: int,
    max_attempts: int,
) -> Mapping[str, object]:
    footer = graceful_stop(
        process,
        state,
        paths,
        str(terminal["graceful_stop_reason"]),
    )
    validate_footer(
        footer,
        native_pid=process.pid,
        attempts=len(attempts),
        expected_detail=str(terminal["graceful_stop_reason"]),
        state=state,
        cumulative=cumulative,
    )
    return_code = process.wait()
    if process.stdout is not None:
        process.stdout.close()
    if return_code != 0:
        raise ExecutionError(f"native process exited {return_code} after graceful stop")
    if paths.stderr.stat().st_size:
        raise ExecutionError("native process emitted unexpected stderr")
    elapsed_us = int((time.monotonic() - started_monotonic) * 1_000_000)
    query_wall_us = sum(
        integer(item.get("native_query_wall_microseconds"), "attempt native wall")
        for item in attempts
    )
    result: dict[str, object] = {
        "schema": RESULT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": now(),
        "classification": terminal["classification"],
        "status": terminal["status"],
        "parent_exact_clause": {
            "source_attempt_id": "O1C-0161",
            "source_result_sha256": parent_result_sha256,
            "proof_classification": "PROVEN_EXACT_STATUS20_M240",
            "parent_mask_hex": target.PARENT_M240_MASK_HEX,
            "parent_width": 240,
            "parent_clause_sha256": target.PARENT_M240_CLAUSE_SHA256,
            "injected_before_queries": True,
        },
        "cold_successor_gate": {
            "source_attempt_id": "O1C-0166",
            "source_result_sha256": o1c0166_terminal_result_sha256,
            "required_classification": "COLD_SUCCESSOR_512_ATTEMPTS_STATUS0",
            "required_attempt_count": 512,
            "source_status0_promoted_to_clause": False,
            "source_in_memory_state_retained": False,
            "fresh_native_pid": process.pid,
            "source_recorded_pids": list(o1c0166_recorded_pids),
            "fresh_native_pid_not_equal_to_source_recorded_pids": True,
            "fresh_process_no_retained_source_state": True,
        },
        "resident_contract": {
            "native_pid": process.pid,
            "native_pid_count": 1,
            "same_solver_instance": True,
            "one_cadical_instance": True,
            "surviving_learned_clause_DB_and_heuristics_retained": True,
            "fresh_native_pid_relative_to_O1C0166": True,
            "fresh_native_pid_not_equal_to_O1C0166_recorded_pids": True,
            "fresh_process_no_retained_o1c0166_state": True,
            "O1C0166_recorded_pids": list(o1c0166_recorded_pids),
            "O1C0166_in_memory_state_retained": False,
            "cold_restart_from_proven_O1C0161_M240_only": True,
            "same_M238_query_every_attempt": True,
            "attempted_drop_variables": [200, 18],
            "receipt_ACK_command_causality": True,
            "maximum_attempts": max_attempts,
            "conflict_limit_per_attempt": 4096,
            "scientific_wall_timeout_seconds": None,
            "semantic_argv": list(semantic_argv),
        },
        "selector_contract": {
            "source": str(target.FROZEN_SELECTOR_ORDER.relative_to(target.ROOT)),
            "source_sha256": target.FROZEN_SELECTOR_ORDER_SHA256,
            "initial_generation": target.INITIAL_SELECTOR_GENERATION,
            "mutable_research_selector_read_at_execution": False,
        },
        "terminal_outcome": terminal,
        "attempts": list(attempts),
        "cumulative": {
            "conflicts": cumulative["conflicts"],
            "decisions": cumulative["decisions"],
            "propagations": cumulative["propagations"],
            "native_query_wall_microseconds": query_wall_us,
            "load_wall_microseconds": load_wall_microseconds,
            "total_wall_microseconds": elapsed_us,
            "control_and_IO_wall_upper_bound_microseconds": max(
                0, elapsed_us - load_wall_microseconds - query_wall_us
            ),
            "controller_observed_peak_rss_bytes": peak_rss_bytes,
        },
        "normalizer_state": state.normalizer.describe(),
        "native_footer": footer,
        "artifacts": {
            "preflight_scientific_payload_sha256": preflight_payload_sha256,
            "live_sha256": target.sha256_path(paths.live),
            "commands_sha256": target.sha256_path(paths.commands),
            "acks_sha256": target.sha256_path(paths.acks),
            "stderr_sha256": target.sha256_path(paths.stderr),
            "frozen_selector_source_sha256": target.sha256_path(
                target.FROZEN_SELECTOR_ORDER
            ),
            "private_order_sha256": target.sha256_path(paths.private_order),
            "private_metadata_sha256": target.sha256_path(paths.private_metadata),
            "pid_manifest_sha256": target.sha256_path(paths.pid_manifest),
        },
        "claim_boundary": {
            "target_or_reveal_consumed": False,
            "cross_query_transfer_claimed": False,
            "same_query_resident_compounding_tested": True,
            "third_pair_cold_successor_tested": True,
            "O1C0166_status0_reinterpreted_as_proof": False,
            "fresh_process_no_retained_o1c0166_state": True,
            "O1C0166_in_memory_state_retained": False,
            "resident_status_change_followed_prior_status0_retries": (
                terminal["status"] in (10, 20) and len(attempts) > 1
            ),
            "new_exact_gain_claimed": terminal["status"] == 20,
            "key_recovery_claimed": terminal["status"] == 10,
            "key_recovery_requires_and_has_public_8_block_PASS": (
                terminal["status"] == 10
            ),
        },
    }
    write_checkpoint(
        paths.checkpoint,
        checkpoint_document(
            native_pid=process.pid,
            stage="complete",
            attempts=attempts,
            state=state,
            load_wall_microseconds=load_wall_microseconds,
            peak_rss_bytes=peak_rss_bytes,
            o1c0166_recorded_pids=o1c0166_recorded_pids,
            terminal=terminal,
        ),
    )
    result_artifacts = result["artifacts"]
    if not isinstance(result_artifacts, dict):
        raise ExecutionError("result artifacts container differs")
    result_artifacts["checkpoint_sha256"] = target.sha256_path(paths.checkpoint)
    atomic_create(paths.result, target.canonical(result) + b"\n", 0o444)
    return result


def drive_process(
    process: subprocess.Popen[bytes],
    paths: RuntimePaths,
    *,
    semantic_argv: Sequence[str],
    preflight_payload_sha256: str,
    started_monotonic: float,
    o1c0166_recorded_pids: Sequence[int],
    parent_result_sha256: str = "0" * 64,
    o1c0166_terminal_result_sha256: str = "0" * 64,
    max_attempts: int = target.MAX_ATTEMPTS,
    sat_verifier: Callable[[object], Mapping[str, object]] = verify_public_sat,
) -> Mapping[str, object]:
    if process.stdout is None:
        raise ExecutionError("native stdout pipe is absent")
    if max_attempts < 1 or max_attempts > target.MAX_ATTEMPTS:
        raise ExecutionError("resident attempt limit is outside the sealed bound")
    predecessor_pids = validate_fresh_process_pid(process.pid, o1c0166_recorded_pids)
    atomic_create(
        paths.pid_manifest,
        target.canonical(
            {
                "schema": "o1c0167-resident-m238-third-pair-pid-manifest-v1",
                "attempt_id": target.ATTEMPT_ID,
                "recorded_at": now(),
                "controller_pid": os.getpid(),
                "native_pid": process.pid,
                "single_native_pid": True,
                "one_cadical_instance": True,
                "fresh_native_pid_relative_to_O1C0166": True,
                "fresh_native_pid_not_equal_to_O1C0166_recorded_pids": True,
                "fresh_process_no_retained_o1c0166_state": True,
                "O1C0166_recorded_pids": list(predecessor_pids),
                "O1C0166_in_memory_state_retained": False,
                "semantic_argv": list(semantic_argv),
                "scientific_wall_timeout_seconds": None,
            }
        )
        + b"\n",
        0o444,
    )
    try:
        _raw_header, header = read_preserve(process.stdout, paths.live, "native header")
        state = validate_header(header, process.pid)
        header_received = time.monotonic()
        load_wall_microseconds = int((header_received - started_monotonic) * 1_000_000)
        peak_rss = sample_rss_bytes(process.pid)
        attempts: list[Mapping[str, object]] = []
        cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
        terminal: dict[str, object] | None = None
        write_checkpoint(
            paths.checkpoint,
            checkpoint_document(
                native_pid=process.pid,
                stage="header_ready",
                attempts=attempts,
                state=state,
                load_wall_microseconds=load_wall_microseconds,
                peak_rss_bytes=peak_rss,
                o1c0166_recorded_pids=predecessor_pids,
            ),
        )

        for attempt_index in range(max_attempts):
            payload = command_payload(state, attempt_index)
            query_started = time.monotonic()
            send_command(process, paths.commands, payload)
            raw_receipt, receipt = read_preserve(
                process.stdout, paths.live, f"native receipt {attempt_index}"
            )
            receipt_preserved = time.monotonic()
            if not raw_receipt:
                raise ExecutionError("native receipt vanished")
            try:
                ingest = state.ingest_receipt(receipt)
            except target.controller.ControllerError as exc:
                raise ExecutionError(
                    f"controller rejected native receipt {attempt_index}"
                ) from exc
            cumulative = validate_cumulative(receipt, cumulative)
            status = integer(receipt.get("status"), "receipt status")
            if status not in (0, 10, 20):
                raise ExecutionError("native receipt status differs")
            rss = sample_rss_bytes(process.pid)
            peak_rss = max(peak_rss, rss)
            # Receipt ingest precedes metadata generation advancement; the
            # metadata replacement is fsynced before this ACK append, and the
            # ACK append is fsynced before this loop can issue another command.
            ack = publish_selector_ack(state, paths, attempt_index)
            ack_completed = time.monotonic()
            native_wall = integer(
                receipt.get("wall_microseconds"), "native query wall microseconds"
            )
            roundtrip_wall = int((receipt_preserved - query_started) * 1_000_000)
            attempt_record: dict[str, object] = {
                "attempt_index": attempt_index,
                "native_pid": process.pid,
                "same_native_pid": True,
                "status": status,
                "query_mask_hex": receipt.get("query_mask_hex"),
                "query_width": receipt.get("query_width"),
                "attempted_drop_mask_hex": receipt.get("attempted_drop_mask_hex"),
                "mask_attempt_ordinal": receipt.get("mask_attempt_ordinal"),
                "retry_of_sequence": receipt.get("retry_of_sequence"),
                "delta_conflicts": receipt.get("delta_conflicts"),
                "delta_decisions": receipt.get("delta_decisions"),
                "delta_propagations": receipt.get("delta_propagations"),
                "cumulative_conflicts": cumulative["conflicts"],
                "cumulative_decisions": cumulative["decisions"],
                "cumulative_propagations": cumulative["propagations"],
                "native_query_wall_microseconds": native_wall,
                "query_roundtrip_wall_microseconds": roundtrip_wall,
                "roundtrip_minus_native_wall_microseconds": max(
                    0, roundtrip_wall - native_wall
                ),
                "post_receipt_control_wall_microseconds": int(
                    (ack_completed - receipt_preserved) * 1_000_000
                ),
                "rss_bytes_after_receipt": rss,
                "controller_observed_peak_rss_bytes": peak_rss,
                "receipt_sha256": target.sha256_bytes(raw_receipt),
                "conditional_normalization": ingest.get("normalization"),
                "selector_ACK": ack,
            }
            attempts.append(attempt_record)
            terminal = _terminal_for_receipt(
                status=status,
                attempt_index=attempt_index,
                attempts=len(attempts),
                receipt=receipt,
                sat_verifier=sat_verifier,
                max_attempts=max_attempts,
            )
            write_checkpoint(
                paths.checkpoint,
                checkpoint_document(
                    native_pid=process.pid,
                    stage="terminal_receipt_ACKed" if terminal else "receipt_ACKed",
                    attempts=attempts,
                    state=state,
                    load_wall_microseconds=load_wall_microseconds,
                    peak_rss_bytes=peak_rss,
                    o1c0166_recorded_pids=predecessor_pids,
                    terminal=terminal,
                ),
            )
            if terminal is not None:
                return _complete_result(
                    process=process,
                    paths=paths,
                    semantic_argv=semantic_argv,
                    preflight_payload_sha256=preflight_payload_sha256,
                    parent_result_sha256=parent_result_sha256,
                    o1c0166_terminal_result_sha256=(o1c0166_terminal_result_sha256),
                    o1c0166_recorded_pids=predecessor_pids,
                    started_monotonic=started_monotonic,
                    attempts=attempts,
                    state=state,
                    terminal=terminal,
                    cumulative=cumulative,
                    load_wall_microseconds=load_wall_microseconds,
                    peak_rss_bytes=peak_rss,
                    max_attempts=max_attempts,
                )
        raise ExecutionError("resident attempt loop ended without a terminal outcome")
    except BaseException:
        drain_after_failure(process, paths.live)
        raise


def write_failure_result(
    paths: RuntimePaths,
    error: BaseException,
    *,
    process: subprocess.Popen[bytes] | None,
) -> None:
    if paths.result.exists() or paths.result.is_symlink():
        return
    value = {
        "schema": RESULT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": now(),
        "classification": "OPERATIONAL_FAILURE_NO_SCIENTIFIC_CLAIM",
        "status": None,
        "error_type": type(error).__name__,
        "error": str(error),
        "native_pid": process.pid if process is not None else None,
        "raw_paid_receipts_preserved_before_validation": True,
        "claim_boundary": {
            "scientific_result_claimed": False,
            "new_exact_gain_claimed": False,
            "key_recovery_claimed": False,
            "cross_query_transfer_claimed": False,
        },
    }
    atomic_create(paths.result, target.canonical(value) + b"\n", 0o444)


def execute() -> Mapping[str, object]:
    envelope, payload, semantic_argv = load_preflight()
    direct = object_(payload.get("direct_continuation"), "direct continuation")
    parent = object_(direct.get("parent"), "PROVEN M240 parent")
    parent_artifact = object_(parent.get("result"), "PROVEN M240 parent artifact")
    parent_result_sha256 = parent_artifact.get("sha256")
    gate = object_(payload.get("o1c0166_terminal_gate"), "O1C-0166 gate")
    gate_artifact = object_(gate.get("result"), "O1C-0166 terminal artifact")
    gate_evidence = object_(gate.get("terminal_evidence"), "O1C-0166 terminal evidence")
    gate_result_sha256 = gate_artifact.get("sha256")
    o1c0166_recorded_pids = [
        integer(gate_evidence.get("controller_pid"), "O1C-0166 controller PID", 1),
        integer(gate_evidence.get("native_pid"), "O1C-0166 native PID", 1),
    ]
    if len(set(o1c0166_recorded_pids)) != 2:
        raise ExecutionError("sealed O1C-0166 recorded PID identity differs")
    if (
        not isinstance(parent_result_sha256, str)
        or len(parent_result_sha256) != 64
        or any(
            character not in "0123456789abcdef" for character in parent_result_sha256
        )
    ):
        raise ExecutionError("sealed PROVEN M240 parent SHA-256 differs")
    if (
        not isinstance(gate_result_sha256, str)
        or len(gate_result_sha256) != 64
        or any(character not in "0123456789abcdef" for character in gate_result_sha256)
    ):
        raise ExecutionError("sealed O1C-0166 terminal SHA-256 differs")
    order_payload = frozen_selector_payload()
    paths = default_paths()
    reserve_outputs(paths, order_payload)
    process: subprocess.Popen[bytes] | None = None
    started = time.monotonic()
    try:
        stderr_handle = paths.stderr.open("ab", buffering=0)
        try:
            process = subprocess.Popen(
                absolute_command(semantic_argv),
                cwd=target.ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_handle,
                start_new_session=True,
            )
            result = drive_process(
                process,
                paths,
                semantic_argv=semantic_argv,
                preflight_payload_sha256=str(envelope["scientific_payload_sha256"]),
                parent_result_sha256=parent_result_sha256,
                o1c0166_terminal_result_sha256=gate_result_sha256,
                o1c0166_recorded_pids=o1c0166_recorded_pids,
                started_monotonic=started,
            )
        finally:
            stderr_handle.flush()
            os.fsync(stderr_handle.fileno())
            stderr_handle.close()
        if paths.stderr.stat().st_size:
            raise ExecutionError("native process emitted unexpected stderr")
        return result
    except BaseException as exc:
        if process is not None and process.poll() is None:
            drain_after_failure(process, paths.live)
        write_failure_result(paths, exc, process=process)
        raise
    finally:
        for path in (paths.live, paths.commands, paths.acks, paths.stderr):
            if path.exists() and not path.is_symlink():
                path.chmod(0o444)
        paths.run_lock.unlink(missing_ok=True)
        fsync_directory(paths.run_lock.parent)


def main() -> int:
    result = execute()
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
