#!/usr/bin/env python3
"""Future gated executor for the sealed O1C-0213 crossover arm."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import IO, Mapping, Sequence

import assumption_crossover_controller as controller
import o1c0213_preflight as target


MAXIMUM_LINE_BYTES = 1 << 20
RESOURCE_GATE_SCHEMA = "o1c0213-parallel-resource-gate-v2"
ACK_SCHEMA = "o1c0213-assumption-crossover-selector-ack-v1"
RESULT_SCHEMA = "o1c0213-assumption-crossover-result-v1"
CHECKPOINT_SCHEMA = "o1c0213-assumption-crossover-checkpoint-v1"
PID_SCHEMA = "o1c0213-assumption-crossover-pid-v1"
REQUIRED_NICE = 10
RESOURCE_CHECK_INTERVAL = 8
MEMORY_PRESSURE_FLOOR_PERCENT = 20
MEMORY_PRESSURE_RECHECK_SECONDS = 5
MEMORY_PRESSURE_COMMAND = Path("/usr/bin/memory_pressure")


class ExecutionError(RuntimeError):
    """A seal, resource gate, path, process, or causal invariant differs."""


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def enforce_low_priority() -> int:
    """Lower this controller and all subsequently inherited children to nice 10."""
    current = os.getpriority(os.PRIO_PROCESS, 0)
    if current < REQUIRED_NICE:
        os.setpriority(os.PRIO_PROCESS, 0, REQUIRED_NICE)
    observed = os.getpriority(os.PRIO_PROCESS, 0)
    if observed < REQUIRED_NICE:
        raise ExecutionError("controller low-priority policy was not applied")
    return observed


def child_environment() -> dict[str, str]:
    """Pin library fan-out to one CPU thread and disable accelerator discovery."""
    environment = dict(os.environ)
    environment.update(
        {
            "OMP_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "VECLIB_MAXIMUM_THREADS": "1",
            "CUDA_VISIBLE_DEVICES": "-1",
        }
    )
    return environment


def memory_pressure_free_percent() -> int:
    """Read macOS' system-wide pressure headroom without touching another PID."""
    try:
        completed = subprocess.run(
            [str(MEMORY_PRESSURE_COMMAND), "-Q"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ExecutionError("memory-pressure resource check failed") from exc
    prefix = "System-wide memory free percentage:"
    for line in completed.stdout.splitlines():
        if line.startswith(prefix):
            value = line.removeprefix(prefix).strip()
            if value.endswith("%"):
                value = value[:-1]
            try:
                percentage = int(value)
            except ValueError as exc:
                raise ExecutionError("memory-pressure percentage is malformed") from exc
            if 0 <= percentage <= 100:
                return percentage
    raise ExecutionError("memory-pressure percentage is absent")


def wait_for_resource_headroom() -> int:
    """Wait between query blocks while memory pressure is below the frozen floor."""
    while True:
        percentage = memory_pressure_free_percent()
        if percentage >= MEMORY_PRESSURE_FLOOR_PERCENT:
            return percentage
        time.sleep(MEMORY_PRESSURE_RECHECK_SECONDS)


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ExecutionError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ExecutionError(f"{label} is not an integer >= {minimum}")
    return value


def strict_canonical_json(path: Path, label: str) -> Mapping[str, object]:
    if not path.is_file() or path.is_symlink():
        raise ExecutionError(f"{label} is absent, non-regular, or a symlink")
    try:
        raw = path.read_bytes()
        parsed = object_(json.loads(raw), label)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ExecutionError(f"{label} is invalid JSON") from exc
    if raw != target.canonical(parsed) + b"\n":
        raise ExecutionError(f"{label} is not canonical JSON")
    return parsed


def find_preflight_capsule() -> Path:
    capsules = sorted(target.HERE.glob(target.CAPSULE_GLOB))
    if len(capsules) != 1:
        raise ExecutionError("exactly one immutable O1C-0213 capsule is required")
    capsule = capsules[0]
    if capsule.stat().st_mode & 0o777 != 0o444:
        raise ExecutionError("O1C-0213 capsule mode differs from 0444")
    return capsule


def load_preflight() -> tuple[Path, Mapping[str, object], Mapping[str, object]]:
    path = find_preflight_capsule()
    envelope = strict_canonical_json(path, "O1C-0213 preflight capsule")
    payload = object_(envelope.get("preflight_payload"), "preflight payload")
    payload_hash = target.sha256_bytes(target.canonical(payload))
    if (
        envelope.get("schema") != target.CAPSULE_SCHEMA
        or envelope.get("attempt_id") != target.ATTEMPT_ID
        or envelope.get("decision") != target.DECISION
        or envelope.get("immutable") is not True
        or payload_hash != envelope.get("preflight_payload_sha256")
        or payload.get("decision") != target.DECISION
        or payload.get("captured_science_calls") != 0
    ):
        raise ExecutionError("O1C-0213 preflight capsule contract differs")
    try:
        reconstructed = target.build_payload()
    except target.PreflightError as exc:
        raise ExecutionError("O1C-0213 preflight no longer reconstructs") from exc
    if target.canonical(payload) != target.canonical(reconstructed):
        raise ExecutionError("O1C-0213 preflight source or dependency drift")
    return path, envelope, payload


def parse_timestamp(value: object, label: str) -> datetime:
    if not isinstance(value, str):
        raise ExecutionError(f"{label} is not an ISO timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ExecutionError(f"{label} is malformed") from exc
    if parsed.tzinfo is None:
        raise ExecutionError(f"{label} lacks a timezone")
    return parsed.astimezone(timezone.utc)


def validate_protected_live_arms(value: object) -> None:
    if not isinstance(value, list) or len(value) != 1:
        raise ExecutionError("resource gate must name exactly protected O1C-0167")
    arm = object_(value[0], "protected live arm")
    if (
        arm.get("attempt_id") != "O1C-0167"
        or integer(arm.get("controller_pid"), "protected controller PID", 1) < 1
        or integer(arm.get("native_pid"), "protected native PID", 1) < 1
        or arm.get("required_untouched") is not True
    ):
        raise ExecutionError("protected O1C-0167 coexistence contract differs")


def validate_resource_gate(
    path: Path,
    *,
    capsule: Path,
    payload: Mapping[str, object],
    current_time: datetime | None = None,
) -> Mapping[str, object]:
    """Require a fresh explicit gate before any directory, output, or PID write."""
    gate = strict_canonical_json(path, "future resource gate")
    if path.stat().st_mode & 0o777 != 0o444:
        raise ExecutionError("future resource gate mode differs from 0444")
    resource = object_(gate.get("resource_snapshot"), "resource snapshot")
    validate_protected_live_arms(resource.get("protected_live_arms"))
    launch = object_(payload.get("launch"), "sealed launch")
    captured = parse_timestamp(gate.get("captured_at"), "resource gate captured_at")
    expires = parse_timestamp(gate.get("expires_at"), "resource gate expires_at")
    observed_now = (current_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if (
        gate.get("schema") != RESOURCE_GATE_SCHEMA
        or gate.get("attempt_id") != target.ATTEMPT_ID
        or gate.get("decision") != "AUTHORIZE_SINGLE_COLD_LAUNCH"
        or gate.get("authorized") is not True
        or gate.get("authorized_by") != "future-explicit-launch-decision"
        or gate.get("preflight_capsule_sha256") != target.sha256_path(capsule)
        or gate.get("preflight_payload_sha256")
        != target.sha256_bytes(target.canonical(payload))
        or gate.get("semantic_argv_sha256") != launch.get("semantic_argv_sha256")
        or gate.get("native_binary_sha256") != target.NATIVE_BINARY_SHA256
        or gate.get("resource_gate_bypass") is not False
        or resource.get("conflicting_scientific_native_pids") != []
        or resource.get("o1c0213_runtime_paths_clear") is not True
        or resource.get("same_repository") is not True
        or resource.get("controller_nice") != REQUIRED_NICE
        or resource.get("solver_threads") != 1
        or resource.get("gpu_mps_metal_enabled") is not False
        or resource.get("resource_wait_enabled") is not True
        or integer(resource.get("available_logical_cpus"), "available logical CPUs", 1)
        < 1
        or integer(resource.get("available_memory_bytes"), "available memory", 1)
        < 1_073_741_824
        or expires <= captured
        or observed_now < captured
        or observed_now > expires
        or (expires - captured).total_seconds() > 300
    ):
        raise ExecutionError("future resource gate contract differs or is stale")
    nonce = gate.get("launch_nonce")
    if (
        not isinstance(nonce, str)
        or len(nonce) != 64
        or any(character not in "0123456789abcdef" for character in nonce)
    ):
        raise ExecutionError("future resource gate launch nonce differs")
    return gate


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
        offset = 0
        while offset < len(payload):
            written = os.write(descriptor, payload[offset:])
            if written <= 0:
                raise ExecutionError(f"exclusive write made no progress: {path}")
            offset += written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    fsync_directory(path.parent)


def atomic_replace(path: Path, payload: bytes, mode: int = 0o444) -> None:
    if path.is_symlink():
        raise ExecutionError(f"atomic destination is a symlink: {path}")
    temporary = path.parent / f".{path.name}.{os.getpid()}.{time.monotonic_ns()}"
    atomic_create(temporary, payload, mode)
    os.replace(temporary, path)
    fsync_directory(path.parent)


def append_fsync(path: Path, payload: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0))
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


def reserve_outputs() -> None:
    try:
        target.validate_output_paths()
    except target.PreflightError as exc:
        raise ExecutionError("future output isolation differs") from exc
    target.RUNTIME_DIR.mkdir(mode=0o700, parents=False, exist_ok=False)
    fsync_directory(target.HERE)
    order = target.FROZEN_O1_ORDER.read_bytes()
    if target.sha256_bytes(order) != target.O1_ORDER_SHA256:
        raise ExecutionError("frozen O1 order changed before reservation")
    atomic_create(target.RUNTIME_SELECTOR_ORDER, order, 0o444)
    metadata = {
        "schema": "o1-256-living-core-selector-order-v1",
        "generation": target.INITIAL_SELECTOR_GENERATION,
        "order_sha256": target.O1_ORDER_SHA256,
    }
    atomic_create(
        target.RUNTIME_SELECTOR_METADATA, target.canonical(metadata) + b"\n", 0o444
    )
    for path in (target.LIVE, target.COMMANDS, target.ACKS, target.STDERR):
        atomic_create(path, b"", 0o600)
    atomic_create(
        target.RUN_LOCK,
        target.canonical(
            {
                "schema": "o1c0213-assumption-crossover-running-lock-v1",
                "controller_pid": os.getpid(),
                "created_at": now(),
            }
        )
        + b"\n",
        0o444,
    )


def absolute_command(argv: Sequence[str]) -> list[str]:
    command = list(argv)
    if command != target.semantic_argv():
        raise ExecutionError("semantic argv differs from the sealed launch")
    command[0] = str(target.ROOT / command[0])
    for option in ("--cnf", "--feed-order", "--live-order", "--order-metadata"):
        try:
            index = command.index(option) + 1
            command[index] = str(target.ROOT / command[index])
        except (ValueError, IndexError) as exc:
            raise ExecutionError(f"sealed semantic argv lacks {option}") from exc
    return command


def parse_line(raw: bytes, label: str) -> Mapping[str, object]:
    if not raw or len(raw) > MAXIMUM_LINE_BYTES or not raw.endswith(b"\n"):
        raise ExecutionError(f"{label} is absent, oversized, or incomplete")
    try:
        return object_(json.loads(raw), label)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ExecutionError(f"{label} is invalid JSON") from exc


def read_preserve(stream: IO[bytes], label: str) -> Mapping[str, object]:
    raw = stream.readline(MAXIMUM_LINE_BYTES + 1)
    if raw:
        append_fsync(target.LIVE, raw)
    return parse_line(raw, label)


def send_command(process: subprocess.Popen[bytes], payload: bytes) -> None:
    if process.stdin is None:
        raise ExecutionError("native stdin pipe is absent")
    append_fsync(target.COMMANDS, payload)
    process.stdin.write(payload)
    process.stdin.flush()


def publish_ack(
    state: controller.AssumptionCrossoverController, sequence: int
) -> Mapping[str, object]:
    generation = state.selector_generation + 1
    metadata = {
        "schema": "o1-256-living-core-selector-order-v1",
        "generation": generation,
        "order_sha256": target.O1_ORDER_SHA256,
    }
    atomic_replace(
        target.RUNTIME_SELECTOR_METADATA, target.canonical(metadata) + b"\n", 0o444
    )
    ingest = state.acknowledge_receipt(sequence, generation, target.O1_ORDER_SHA256)
    ack = {
        "schema": ACK_SCHEMA,
        "receipt_sequence": sequence,
        "selector_generation": generation,
        "selector_order_sha256": target.O1_ORDER_SHA256,
        "metadata_fsynced_before_ack": True,
        "ack_fsynced_before_next_command": True,
        "controller_ingest": ingest,
    }
    append_fsync(target.ACKS, target.canonical(ack) + b"\n")
    return ack


def validate_footer(
    footer: Mapping[str, object],
    *,
    native_pid: int,
    expected_queries: int,
    expected_reason: str,
) -> None:
    if (
        footer.get("schema") != controller.FOOTER_SCHEMA
        or footer.get("native_pid") != native_pid
        or footer.get("append_only") is not True
        or footer.get("explicit_terminal") is not True
        or footer.get("query_count") != expected_queries
        or footer.get("next_sequence") != expected_queries + 1
        or footer.get("terminal_reason") != "controller_stop"
        or footer.get("terminal_detail") != expected_reason
    ):
        raise ExecutionError("native crossover footer contract differs")


def validate_model_assumptions(model_hex: object) -> str:
    if (
        not isinstance(model_hex, str)
        or len(model_hex) != 64
        or any(character not in "0123456789abcdef" for character in model_hex)
    ):
        raise ExecutionError("SAT key model encoding differs")
    model = bytes.fromhex(model_hex)
    candidate = bytes.fromhex(controller.CANDIDATE_HEX)
    query = bytes.fromhex(controller.QUERY_M238_MASK_HEX)
    if any(
        (left ^ right) & selected
        for left, right, selected in zip(model, candidate, query, strict=True)
    ):
        raise ExecutionError("SAT key model violates the sealed M238 assumptions")
    return model_hex


def verify_public_sat(model_hex: object) -> Mapping[str, object]:
    """Independently reproduce all eight public blocks before a recovery claim."""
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
        raise ExecutionError("SAT model failed independent public eight-block ChaCha20")
    return {
        "verification": "PASS",
        "method": "independent public eight-block ChaCha20 recomputation",
        "verified_blocks": public.block_count,
        "public_view_sha256": public.digest(),
        "key_sha256": target.sha256_bytes(model),
        "historical_reveal_read": False,
    }


def command_payload(
    state: controller.AssumptionCrossoverController, sequence: int
) -> bytes:
    _command, payload = state.query_command(
        controller.DROP_MASK_HEX,
        command_id=f"O1C0213_M238_{sequence:03d}",
        policy_label="assumption_crossover_m238",
        context_label="m238_p200_p18",
        phase="motif",
        retry_prior_status0=sequence > 0,
    )
    return payload


def checkpoint(
    *,
    native_pid: int,
    attempts: Sequence[Mapping[str, object]],
    terminal: Mapping[str, object] | None,
) -> None:
    value = {
        "schema": CHECKPOINT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": now(),
        "native_pid": native_pid,
        "attempt_count": len(attempts),
        "attempts": list(attempts),
        "terminal": terminal,
        "crossover_sequence": controller.CROSSOVER_SEQUENCE,
        "target_or_reveal_consumed": False,
    }
    atomic_replace(target.CHECKPOINT, target.canonical(value) + b"\n", 0o444)


def drive(
    process: subprocess.Popen[bytes],
    *,
    preflight_capsule: Path,
    resource_gate: Path,
) -> Mapping[str, object]:
    if process.stdout is None:
        raise ExecutionError("native stdout pipe is absent")
    header = read_preserve(process.stdout, "native crossover header")
    if header.get("native_pid") != process.pid:
        raise ExecutionError("native header PID differs from spawned PID")
    try:
        state = controller.AssumptionCrossoverController(header)
    except controller.ControllerError as exc:
        raise ExecutionError("controller rejected native crossover header") from exc
    atomic_create(
        target.PID_MANIFEST,
        target.canonical(
            {
                "schema": PID_SCHEMA,
                "attempt_id": target.ATTEMPT_ID,
                "recorded_at": now(),
                "controller_pid": os.getpid(),
                "controller_nice": os.getpriority(os.PRIO_PROCESS, 0),
                "native_pid": process.pid,
                "native_nice": os.getpriority(os.PRIO_PROCESS, process.pid),
                "single_cold_native_pid": True,
                "solver_threads": 1,
                "gpu_mps_metal_enabled": False,
                "resource_check_interval_queries": RESOURCE_CHECK_INTERVAL,
                "memory_pressure_floor_percent": MEMORY_PRESSURE_FLOOR_PERCENT,
                "semantic_argv": target.semantic_argv(),
                "preflight_capsule_sha256": target.sha256_path(preflight_capsule),
                "resource_gate_sha256": target.sha256_path(resource_gate),
            }
        )
        + b"\n",
        0o444,
    )
    attempts: list[Mapping[str, object]] = []
    terminal: dict[str, object] | None = None
    for sequence in range(controller.MAX_ATTEMPTS):
        memory_headroom = None
        if sequence % RESOURCE_CHECK_INTERVAL == 0:
            memory_headroom = wait_for_resource_headroom()
        send_command(process, command_payload(state, sequence))
        receipt = read_preserve(process.stdout, f"native receipt {sequence}")
        try:
            ingest = state.ingest_receipt(receipt)
        except controller.ControllerError as exc:
            raise ExecutionError(f"controller rejected receipt {sequence}") from exc
        status = integer(receipt.get("status"), "receipt status")
        ack = publish_ack(state, sequence)
        attempt = {
            "sequence": sequence,
            "status": status,
            "query_mask_hex": receipt.get("query_mask_hex"),
            "query_width": receipt.get("query_width"),
            "assumption_order_source": receipt.get("assumption_order_source"),
            "assumption_order_sha256": receipt.get("assumption_order_sha256"),
            "assumption_count": receipt.get("assumption_count"),
            "delta_conflicts": receipt.get("delta_conflicts"),
            "delta_decisions": receipt.get("delta_decisions"),
            "delta_propagations": receipt.get("delta_propagations"),
            "memory_pressure_free_percent_at_boundary": memory_headroom,
            "controller_ingest": ingest,
            "selector_ack": ack,
        }
        attempts.append(attempt)
        if status == 10:
            verification = verify_public_sat(receipt.get("key_model_hex"))
            terminal = {
                "classification": "PUBLIC_8_BLOCK_KEY_RECOVERY",
                "status": 10,
                "sequence": sequence,
                "independent_public_verification": verification,
            }
        elif status == 20:
            terminal = {
                "classification": "EXACT_STATUS20_CORE",
                "status": 20,
                "sequence": sequence,
                "result_core_mask_hex": receipt.get("result_core_mask_hex"),
                "result_core_width": receipt.get("result_core_width"),
            }
        elif sequence == controller.MAX_ATTEMPTS - 1:
            terminal = {
                "classification": "ASSUMPTION_CROSSOVER_512_ATTEMPTS_STATUS0",
                "status": 0,
                "sequence": sequence,
            }
        checkpoint(native_pid=process.pid, attempts=attempts, terminal=terminal)
        if terminal is not None:
            break
    if terminal is None:
        raise ExecutionError("resident crossover loop ended without a terminal")
    stop_reason = f"o1c0213_terminal_status_{terminal['status']}"
    send_command(process, state.stop_command(stop_reason))
    footer = read_preserve(process.stdout, "native crossover footer")
    validate_footer(
        footer,
        native_pid=process.pid,
        expected_queries=len(attempts),
        expected_reason=stop_reason,
    )
    if process.stdin is not None:
        process.stdin.close()
    return_code = process.wait()
    if return_code != 0:
        raise ExecutionError(f"native exited {return_code} after graceful stop")
    result = {
        "schema": RESULT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": now(),
        "classification": terminal["classification"],
        "status": terminal["status"],
        "terminal": terminal,
        "attempt_count": len(attempts),
        "attempts": attempts,
        "native_footer": footer,
        "crossover_contract": {
            "cutoff_sequence": controller.CROSSOVER_SEQUENCE,
            "natural_receipts": sum(
                row["assumption_order_source"] == "natural-feed" for row in attempts
            ),
            "selector_receipts": sum(
                row["assumption_order_source"] == "selector" for row in attempts
            ),
            "all_counts_equal_query_width": all(
                row["assumption_count"] == row["query_width"] for row in attempts
            ),
            "controller_nice": os.getpriority(os.PRIO_PROCESS, 0),
            "solver_threads": 1,
            "gpu_mps_metal_enabled": False,
            "resource_check_interval_queries": RESOURCE_CHECK_INTERVAL,
            "memory_pressure_floor_percent": MEMORY_PRESSURE_FLOOR_PERCENT,
        },
        "artifacts": {
            "preflight_capsule_sha256": target.sha256_path(preflight_capsule),
            "resource_gate_sha256": target.sha256_path(resource_gate),
            "live_sha256": target.sha256_path(target.LIVE),
            "commands_sha256": target.sha256_path(target.COMMANDS),
            "acks_sha256": target.sha256_path(target.ACKS),
            "checkpoint_sha256": target.sha256_path(target.CHECKPOINT),
            "pid_manifest_sha256": target.sha256_path(target.PID_MANIFEST),
        },
        "claim_boundary": {
            "target_or_reveal_consumed": False,
            "key_recovery_claimed": terminal["status"] == 10,
            "key_recovery_requires_public_8_block_pass": terminal["status"] == 10,
            "exact_core_claimed_only_on_status20": terminal["status"] == 20,
        },
    }
    atomic_create(target.RESULT, target.canonical(result) + b"\n", 0o444)
    return result


def execute(resource_gate_path: Path) -> Mapping[str, object]:
    capsule, _envelope, payload = load_preflight()
    validate_resource_gate(resource_gate_path, capsule=capsule, payload=payload)
    enforce_low_priority()
    wait_for_resource_headroom()
    reserve_outputs()
    process: subprocess.Popen[bytes] | None = None
    try:
        stderr_handle = target.STDERR.open("ab", buffering=0)
        try:
            process = subprocess.Popen(
                absolute_command(target.semantic_argv()),
                cwd=target.ROOT,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=stderr_handle,
                env=child_environment(),
                start_new_session=True,
            )
            result = drive(
                process,
                preflight_capsule=capsule,
                resource_gate=resource_gate_path,
            )
        finally:
            stderr_handle.flush()
            os.fsync(stderr_handle.fileno())
            stderr_handle.close()
        if target.STDERR.stat().st_size:
            raise ExecutionError("native emitted unexpected stderr")
        return result
    finally:
        for path in (target.LIVE, target.COMMANDS, target.ACKS, target.STDERR):
            if path.exists() and not path.is_symlink():
                path.chmod(0o444)
        if process is not None and process.poll() is None:
            # Future operational cleanup only. This code path is unreachable
            # during preflight/tests because no resource gate is created.
            process.terminate()
            process.wait(timeout=10)
        target.RUN_LOCK.unlink(missing_ok=True)
        if target.RUNTIME_DIR.exists():
            fsync_directory(target.RUNTIME_DIR)


def validate_only() -> Mapping[str, object]:
    capsule, envelope, payload = load_preflight()
    return {
        "attempt_id": target.ATTEMPT_ID,
        "decision": target.DECISION,
        "capsule": str(capsule.relative_to(target.ROOT)),
        "capsule_sha256": target.sha256_path(capsule),
        "preflight_payload_sha256": envelope["preflight_payload_sha256"],
        "semantic_argv_sha256": object_(payload["launch"], "launch")[
            "semantic_argv_sha256"
        ],
        "resource_gate_present": target.RESOURCE_GATE.exists(),
        "launch_performed": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument("--resource-gate", type=Path)
    arguments = parser.parse_args()
    if arguments.validate_only:
        result = validate_only()
    else:
        if arguments.resource_gate is None:
            raise ExecutionError("--resource-gate is required for any future launch")
        result = execute(arguments.resource_gate.resolve())
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
