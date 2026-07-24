#!/usr/bin/env python3
"""Resource-gated executor for the bounded O1C-0236 adaptive arm."""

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

import adaptive_assumption_controller as controller
import adaptive_order_policy as policy
import o1c0236_preflight as target


MAXIMUM_LINE_BYTES = 1 << 20
RESOURCE_GATE_SCHEMA = "o1c0236-resource-gate-v1"
ACK_SCHEMA = "o1c0236-adaptive-selector-ack-v1"
CHECKPOINT_SCHEMA = "o1c0236-adaptive-assumption-checkpoint-v1"
RESULT_SCHEMA = "o1c0236-adaptive-assumption-result-v1"
PID_SCHEMA = "o1c0236-adaptive-assumption-pid-v1"
RUN_LOCK_SCHEMA = "o1c0236-adaptive-assumption-running-lock-v1"
SELECTOR_METADATA_SCHEMA = "o1-256-living-core-selector-order-v1"
REQUIRED_NICE = 10
RESOURCE_CHECK_INTERVAL = 8
MEMORY_PRESSURE_FLOOR_PERCENT = 20
MEMORY_PRESSURE_RECHECK_SECONDS = 5
RSS_TARGET_BYTES = 1_073_741_824
MEMORY_PRESSURE_COMMAND = Path("/usr/bin/memory_pressure")
PS_COMMAND = Path("/bin/ps")


class ExecutionError(RuntimeError):
    """A seal, resource, publication, process, or causal invariant differs."""


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def enforce_low_priority() -> int:
    current = os.getpriority(os.PRIO_PROCESS, 0)
    if current < REQUIRED_NICE:
        os.setpriority(os.PRIO_PROCESS, 0, REQUIRED_NICE)
    observed = os.getpriority(os.PRIO_PROCESS, 0)
    if observed < REQUIRED_NICE:
        raise ExecutionError("controller low-priority policy was not applied")
    return observed


def child_environment() -> dict[str, str]:
    environment = dict(os.environ)
    environment.update(
        {
            "OMP_NUM_THREADS": "1",
            "OPENBLAS_NUM_THREADS": "1",
            "MKL_NUM_THREADS": "1",
            "VECLIB_MAXIMUM_THREADS": "1",
            "CUDA_VISIBLE_DEVICES": "-1",
            "PYTORCH_ENABLE_MPS_FALLBACK": "0",
            "O1_DISABLE_ACCELERATORS": "1",
        }
    )
    return environment


def memory_pressure_free_percent() -> int:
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
        if not line.startswith(prefix):
            continue
        raw = line.removeprefix(prefix).strip().removesuffix("%")
        try:
            percentage = int(raw)
        except ValueError as exc:
            raise ExecutionError("memory-pressure percentage is malformed") from exc
        if 0 <= percentage <= 100:
            return percentage
    raise ExecutionError("memory-pressure percentage is absent")


def process_rss_bytes(pid: int) -> int:
    try:
        completed = subprocess.run(
            [str(PS_COMMAND), "-o", "rss=", "-p", str(pid)],
            check=True,
            capture_output=True,
            text=True,
        )
        rows = completed.stdout.split()
        if len(rows) != 1:
            raise ValueError("RSS row count differs")
        kibibytes = int(rows[0])
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise ExecutionError("native RSS read failed") from exc
    if kibibytes < 0:
        raise ExecutionError("native RSS is negative")
    return kibibytes * 1024


def wait_for_resource_headroom(native_pid: int | None = None) -> dict[str, int | None]:
    """Wait at a safe command boundary; never signal or displace another process."""
    while True:
        percentage = memory_pressure_free_percent()
        rss = process_rss_bytes(native_pid) if native_pid is not None else None
        if percentage >= MEMORY_PRESSURE_FLOOR_PERCENT and (
            rss is None or rss < RSS_TARGET_BYTES
        ):
            return {
                "memory_pressure_free_percent": percentage,
                "native_rss_bytes": rss,
            }
        time.sleep(MEMORY_PRESSURE_RECHECK_SECONDS)


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ExecutionError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ExecutionError(f"{label} is not an integer >= {minimum}")
    return value


def sha256_text(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or value.lower() != value
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise ExecutionError(f"{label} is not a canonical SHA-256")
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
        raise ExecutionError("exactly one immutable O1C-0236 capsule is required")
    capsule = capsules[0]
    if capsule.stat().st_mode & 0o777 != 0o444:
        raise ExecutionError("O1C-0236 capsule mode differs from 0444")
    return capsule


def load_preflight() -> tuple[Path, Mapping[str, object], Mapping[str, object]]:
    path = find_preflight_capsule()
    envelope = strict_canonical_json(path, "O1C-0236 preflight capsule")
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
        raise ExecutionError("O1C-0236 preflight capsule contract differs")
    try:
        reconstructed = target.build_payload()
    except target.PreflightError as exc:
        raise ExecutionError("O1C-0236 preflight no longer reconstructs") from exc
    if target.canonical(payload) != target.canonical(reconstructed):
        raise ExecutionError("O1C-0236 preflight source or dependency drift")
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


def validate_protected_process(value: object) -> None:
    if not isinstance(value, list) or len(value) != 1:
        raise ExecutionError("resource gate must name exactly protected PID 39826")
    protected = object_(value[0], "protected process")
    if (
        protected.get("pid") != target.PROTECTED_PID
        or protected.get("required_untouched") is not True
        or protected.get("inspection_mode") != "read-only"
    ):
        raise ExecutionError("protected PID 39826 contract differs")


def validate_resource_gate(
    path: Path,
    *,
    capsule: Path,
    payload: Mapping[str, object],
    current_time: datetime | None = None,
) -> Mapping[str, object]:
    gate = strict_canonical_json(path, "O1C-0236 resource gate")
    if path.stat().st_mode & 0o777 != 0o444:
        raise ExecutionError("O1C-0236 resource gate mode differs from 0444")
    resource = object_(gate.get("resource_snapshot"), "resource snapshot")
    validate_protected_process(resource.get("protected_processes"))
    launch = object_(payload.get("launch"), "sealed launch")
    captured = parse_timestamp(gate.get("captured_at"), "resource gate captured_at")
    expires = parse_timestamp(gate.get("expires_at"), "resource gate expires_at")
    observed_now = (current_time or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if (
        gate.get("schema") != RESOURCE_GATE_SCHEMA
        or gate.get("attempt_id") != target.ATTEMPT_ID
        or gate.get("decision") != "AUTHORIZE_SINGLE_ADAPTIVE_LAUNCH"
        or gate.get("authorized") is not True
        or gate.get("preflight_capsule_sha256") != target.sha256_path(capsule)
        or gate.get("preflight_payload_sha256")
        != target.sha256_bytes(target.canonical(payload))
        or gate.get("semantic_argv_sha256") != launch.get("semantic_argv_sha256")
        or gate.get("native_binary_sha256") != target.NATIVE_BINARY_SHA256
        or gate.get("control_live_sha256") != target.CONTROL_LIVE_SHA256
        or gate.get("resource_gate_bypass") is not False
        or resource.get("conflicting_scientific_native_pids") != []
        or resource.get("o1c0236_runtime_paths_clear") is not True
        or resource.get("same_repository") is not True
        or resource.get("one_additional_cpu_confirmed") is not True
        or integer(resource.get("available_logical_cpus"), "available logical CPUs", 1)
        < 1
        or integer(resource.get("available_memory_bytes"), "available memory", 1)
        < RSS_TARGET_BYTES
        or resource.get("controller_nice") != REQUIRED_NICE
        or resource.get("solver_threads") != 1
        or resource.get("gpu_mps_metal_enabled") is not False
        or resource.get("resource_wait_enabled") is not True
        or resource.get("rss_target_bytes") != RSS_TARGET_BYTES
        or expires <= captured
        or observed_now < captured
        or observed_now > expires
        or (expires - captured).total_seconds() > 300
    ):
        raise ExecutionError("O1C-0236 resource gate contract differs or is stale")
    nonce = gate.get("launch_nonce")
    if (
        not isinstance(nonce, str)
        or len(nonce) != 64
        or any(character not in "0123456789abcdef" for character in nonce)
    ):
        raise ExecutionError("resource gate launch nonce differs")
    return gate


def fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_all(descriptor: int, payload: bytes, label: str) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset:])
        if written <= 0:
            raise ExecutionError(f"{label} made no progress")
        offset += written


def atomic_create(path: Path, payload: bytes, mode: int = 0o600) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        _write_all(descriptor, payload, f"exclusive write {path}")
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
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
    )
    try:
        _write_all(descriptor, payload, f"append {path}")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def selector_metadata(generation: int, order_sha256: str) -> dict[str, object]:
    return {
        "schema": SELECTOR_METADATA_SCHEMA,
        "generation": generation,
        "order_sha256": sha256_text(order_sha256, "selector order SHA-256"),
    }


def validate_selector_pair(
    order_path: Path,
    metadata_path: Path,
    *,
    expected_generation: int,
    expected_sha256: str,
) -> tuple[int, ...]:
    metadata = strict_canonical_json(metadata_path, "runtime selector metadata")
    if (
        metadata.get("schema") != SELECTOR_METADATA_SCHEMA
        or metadata.get("generation") != expected_generation
        or metadata.get("order_sha256") != expected_sha256
    ):
        raise ExecutionError("runtime selector metadata differs or is stale")
    if not order_path.is_file() or order_path.is_symlink():
        raise ExecutionError("runtime selector order is absent or non-regular")
    payload = order_path.read_bytes()
    if target.sha256_bytes(payload) != expected_sha256:
        raise ExecutionError("runtime selector order and metadata SHA differ")
    try:
        values = tuple(int(row) for row in payload.decode("ascii").splitlines())
        order = target.validate_order(values, "runtime selector order")
    except (UnicodeError, ValueError, target.PreflightError) as exc:
        raise ExecutionError("runtime selector order is malformed") from exc
    if target.order_bytes(order) != payload:
        raise ExecutionError("runtime selector order encoding differs")
    return order


def reserve_outputs() -> None:
    try:
        target.validate_output_paths()
    except target.PreflightError as exc:
        raise ExecutionError("O1C-0236 output isolation differs") from exc
    target.RUNTIME_DIR.mkdir(mode=0o700, parents=False, exist_ok=False)
    fsync_directory(target.HERE)
    initial = target.FROZEN_O1_ORDER.read_bytes()
    if target.sha256_bytes(initial) != target.O1_ORDER_SHA256:
        raise ExecutionError("frozen O1 order changed before reservation")
    atomic_create(target.RUNTIME_SELECTOR_ORDER, initial, 0o444)
    atomic_create(
        target.RUNTIME_SELECTOR_METADATA,
        target.canonical(
            selector_metadata(
                target.INITIAL_SELECTOR_GENERATION,
                target.O1_ORDER_SHA256,
            )
        )
        + b"\n",
        0o444,
    )
    validate_selector_pair(
        target.RUNTIME_SELECTOR_ORDER,
        target.RUNTIME_SELECTOR_METADATA,
        expected_generation=target.INITIAL_SELECTOR_GENERATION,
        expected_sha256=target.O1_ORDER_SHA256,
    )
    for path in (target.LIVE, target.COMMANDS, target.ACKS, target.STDERR):
        atomic_create(path, b"", 0o600)
    atomic_create(
        target.RUN_LOCK,
        target.canonical(
            {
                "schema": RUN_LOCK_SCHEMA,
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


def query_subsequence(order: Sequence[int]) -> tuple[int, ...]:
    full = target.validate_order(order, "actuated full order")
    selected = frozenset(
        controller.variables_from_mask(controller.QUERY_M238_MASK_HEX)
    )
    subsequence = tuple(variable for variable in full if variable in selected)
    if len(subsequence) != 238 or set(subsequence) != set(selected):
        raise ExecutionError("actuated query-variable subsequence differs")
    return subsequence


def query_order_sha256(order: Sequence[int]) -> str:
    subsequence = query_subsequence(order)
    payload = "".join(f"{variable}\n" for variable in subsequence).encode("ascii")
    return target.sha256_bytes(payload)


def actuation_evidence(
    state: controller.AdaptiveAssumptionController,
    sequence: int,
) -> dict[str, object]:
    if sequence < controller.CROSSOVER_SEQUENCE:
        source = "natural-feed"
        order = target.parse_order(
            target.FROZEN_NATURAL_ORDER,
            target.NATURAL_ORDER_SHA256,
            "natural feed order",
        )
    else:
        source = "selector"
        order = state.order_for_sequence(sequence)
    full_payload = target.order_bytes(order)
    full_sha256 = target.sha256_bytes(full_payload)
    if source == "selector" and full_sha256 != state.order_sha256_for_sequence(sequence):
        raise ExecutionError("policy selector order SHA differs before dispatch")
    return {
        "sequence": sequence,
        "assumption_order_source": source,
        "actuated_full_order_sha256": full_sha256,
        "actuated_query_order_sha256": query_order_sha256(order),
        "actuated_query_order_count": len(query_subsequence(order)),
        "controller_selector_order_sha256": state.selector_order_sha256,
        "policy_full_order_sha256": state.order_sha256_for_sequence(sequence),
    }


def assert_pre_adaptive_parity(
    receipt: Mapping[str, object],
    *,
    sequence: int,
    controls: Sequence[Mapping[str, object]],
) -> None:
    if sequence >= controller.ADAPTIVE_START:
        return
    if sequence >= len(controls):
        raise ExecutionError("committed control prefix is too short")
    try:
        actual = target.parity_projection(receipt)
        expected = target.parity_projection(controls[sequence])
    except target.PreflightError as exc:
        raise ExecutionError("pre-adaptive parity projection failed") from exc
    if actual != expected:
        differing = [
            field
            for field in target.CONTROL_PARITY_FIELDS
            if actual.get(field) != expected.get(field)
        ]
        raise ExecutionError(
            f"pre-adaptive deterministic parity differs at r{sequence}: "
            + ", ".join(differing)
        )


def publish_ack(
    state: controller.AdaptiveAssumptionController,
    sequence: int,
) -> Mapping[str, object]:
    pending = object_(state.pending_selector_update(), "pending selector update")
    if pending.get("receipt_sequence") != sequence:
        raise ExecutionError("pending selector update receipt sequence differs")
    publish_for = pending.get("publish_for_sequence")
    terminal_status = pending.get("terminal_status")
    if publish_for is not None:
        publish_for = integer(publish_for, "publish-for sequence")
        if publish_for != sequence + 1 or publish_for >= controller.MAX_ATTEMPTS:
            raise ExecutionError("pending next selector sequence differs")
        if terminal_status is not None:
            raise ExecutionError("terminal receipt requested a future selector order")
    elif sequence != controller.MAX_ATTEMPTS - 1 and terminal_status not in (10, 20):
        raise ExecutionError("nonterminal receipt omitted its next selector order")
    raw_order = pending.get("order")
    if not isinstance(raw_order, (list, tuple)):
        raise ExecutionError("pending selector order is not a sequence")
    try:
        order = target.validate_order(raw_order, "pending selector order")
        expected_bytes = target.order_bytes(order)
    except target.PreflightError as exc:
        raise ExecutionError("pending selector order is malformed") from exc
    raw_bytes = pending.get("order_bytes")
    if not isinstance(raw_bytes, bytes) or raw_bytes != expected_bytes:
        raise ExecutionError("pending selector order bytes differ")
    order_sha256 = sha256_text(
        pending.get("order_sha256"), "pending selector order SHA-256"
    )
    if target.sha256_bytes(raw_bytes) != order_sha256:
        raise ExecutionError("pending selector order hash differs")
    generation = state.selector_generation + 1

    # The order is durable before metadata exposes its generation/hash pair.
    atomic_replace(target.RUNTIME_SELECTOR_ORDER, raw_bytes, 0o444)
    atomic_replace(
        target.RUNTIME_SELECTOR_METADATA,
        target.canonical(selector_metadata(generation, order_sha256)) + b"\n",
        0o444,
    )
    persisted = validate_selector_pair(
        target.RUNTIME_SELECTOR_ORDER,
        target.RUNTIME_SELECTOR_METADATA,
        expected_generation=generation,
        expected_sha256=order_sha256,
    )
    if persisted != order:
        raise ExecutionError("persisted selector order semantics differ")
    try:
        ingest = state.acknowledge_receipt(sequence, generation, order_sha256)
    except controller.ControllerError as exc:
        raise ExecutionError("controller rejected selector ACK") from exc
    ack = {
        "schema": ACK_SCHEMA,
        "receipt_sequence": sequence,
        "publish_for_sequence": publish_for,
        "terminal_status": terminal_status,
        "selector_generation": generation,
        "selector_order_sha256": order_sha256,
        "selector_query_order_sha256": query_order_sha256(order),
        "selector_query_order_count": len(query_subsequence(order)),
        "order_fsynced_before_metadata": True,
        "metadata_fsynced_before_controller_ack": True,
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
    state: controller.AdaptiveAssumptionController,
    sequence: int,
) -> tuple[Mapping[str, object], bytes]:
    command, payload = state.query_command(
        controller.DROP_MASK_HEX,
        command_id=f"O1C0236_M238_{sequence:03d}",
        policy_label="assumption_crossover_m238",
        context_label="m238_p200_p18",
        phase="motif",
        retry_prior_status0=sequence > 0,
    )
    return command, payload


def policy_snapshot(
    state: controller.AdaptiveAssumptionController,
) -> Mapping[str, object]:
    value = object_(state.policy_description(), "policy description")
    bounded = object_(value.get("bounded_state"), "bounded policy state")
    carriers = value.get("carriers")
    failures = value.get("failure_hashes")
    if (
        not isinstance(carriers, list)
        or len(carriers) != 238
        or not isinstance(failures, list)
        or len(failures) > 8
        or bounded.get("carrier_count") != 238
        or bounded.get("current_block_rows_max") != 8
        or bounded.get("failure_hash_ring_max") != 8
    ):
        raise ExecutionError("policy description violates bounded-state contract")
    target.canonical(value)
    return value


def checkpoint_value(
    *,
    state: controller.AdaptiveAssumptionController,
    native_pid: int,
    attempt_count: int,
    last_attempt: Mapping[str, object] | None,
    terminal: Mapping[str, object] | None,
    parity_matched_count: int,
) -> dict[str, object]:
    return {
        "schema": CHECKPOINT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": now(),
        "native_pid": native_pid,
        "attempt_count": attempt_count,
        "last_attempt": last_attempt,
        "terminal": terminal,
        "selector_generation": state.selector_generation,
        "selector_order_sha256": state.selector_order_sha256,
        "policy_state": policy_snapshot(state),
        "pre_adaptive_control": {
            "required_count": controller.ADAPTIVE_START,
            "matched_count": parity_matched_count,
            "projection_sha256": target.CONTROL_PREFIX_PROJECTION_SHA256,
        },
        "bounded_checkpoint": True,
        "target_or_reveal_consumed": False,
    }


def write_checkpoint(value: Mapping[str, object]) -> None:
    atomic_replace(target.CHECKPOINT, target.canonical(value) + b"\n", 0o444)


def result_value(
    *,
    state: controller.AdaptiveAssumptionController,
    terminal: Mapping[str, object],
    attempts: Sequence[Mapping[str, object]],
    footer: Mapping[str, object],
    parity_matched_count: int,
    preflight_capsule: Path,
    resource_gate: Path,
) -> dict[str, object]:
    return {
        "schema": RESULT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": now(),
        "classification": terminal["classification"],
        "status": terminal["status"],
        "terminal": terminal,
        "attempt_count": len(attempts),
        "attempts": list(attempts),
        "native_footer": footer,
        "final_selector_generation": state.selector_generation,
        "final_selector_order_sha256": state.selector_order_sha256,
        "final_policy_state": policy_snapshot(state),
        "pre_adaptive_control": {
            "required_count": controller.ADAPTIVE_START,
            "matched_count": parity_matched_count,
            "all_required_matched": parity_matched_count
            == min(len(attempts), controller.ADAPTIVE_START),
            "terminal_live_sha256": target.CONTROL_LIVE_SHA256,
            "projection_sha256": target.CONTROL_PREFIX_PROJECTION_SHA256,
        },
        "actuation_contract": {
            "natural_receipts": sum(
                row["assumption_order_source"] == "natural-feed" for row in attempts
            ),
            "selector_receipts": sum(
                row["assumption_order_source"] == "selector" for row in attempts
            ),
            "all_query_order_counts_238": all(
                row["actuated_query_order_count"] == 238 for row in attempts
            ),
            "first_adaptive_sequence": controller.ADAPTIVE_START,
            "first_exploit_sequence": policy.EXPLOIT_START,
            "order_bytes_before_metadata_before_ack_before_command": True,
            "solver_threads": 1,
            "controller_nice": os.getpriority(os.PRIO_PROCESS, 0),
            "gpu_mps_metal_enabled": False,
            "rss_target_bytes": RSS_TARGET_BYTES,
        },
        "artifacts": {
            "preflight_capsule_sha256": target.sha256_path(preflight_capsule),
            "resource_gate_sha256": target.sha256_path(resource_gate),
            "control_live_sha256": target.sha256_path(target.CONTROL_LIVE),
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
    base_order = target.parse_order(
        target.FROZEN_O1_ORDER,
        target.O1_ORDER_SHA256,
        "frozen O1 order",
    )
    query_variables = controller.variables_from_mask(controller.QUERY_M238_MASK_HEX)
    try:
        state = controller.AdaptiveAssumptionController(
            header,
            base_order,
            query_variables,
        )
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
                "single_native_pid": True,
                "solver_threads": 1,
                "gpu_mps_metal_enabled": False,
                "rss_target_bytes": RSS_TARGET_BYTES,
                "resource_check_interval_queries": RESOURCE_CHECK_INTERVAL,
                "memory_pressure_floor_percent": MEMORY_PRESSURE_FLOOR_PERCENT,
                "protected_pid_read_only": target.PROTECTED_PID,
                "semantic_argv": target.semantic_argv(),
                "preflight_capsule_sha256": target.sha256_path(preflight_capsule),
                "resource_gate_sha256": target.sha256_path(resource_gate),
            }
        )
        + b"\n",
        0o444,
    )
    controls = target.control_prefix_receipts()
    attempts: list[Mapping[str, object]] = []
    terminal: dict[str, object] | None = None
    parity_matched_count = 0
    for sequence in range(controller.MAX_ATTEMPTS):
        resource: Mapping[str, object] | None = None
        if sequence % RESOURCE_CHECK_INTERVAL == 0:
            resource = wait_for_resource_headroom(process.pid)
        validate_selector_pair(
            target.RUNTIME_SELECTOR_ORDER,
            target.RUNTIME_SELECTOR_METADATA,
            expected_generation=state.selector_generation,
            expected_sha256=state.selector_order_sha256,
        )
        actuation = actuation_evidence(state, sequence)
        command, payload = command_payload(state, sequence)
        if command.get("expected_selector_order_sha256") != state.selector_order_sha256:
            raise ExecutionError("command selector SHA differs before dispatch")
        send_command(process, payload)
        receipt = read_preserve(process.stdout, f"native receipt {sequence}")
        assert_pre_adaptive_parity(receipt, sequence=sequence, controls=controls)
        if sequence < controller.ADAPTIVE_START:
            parity_matched_count += 1
        if (
            receipt.get("assumption_order_source")
            != actuation["assumption_order_source"]
            or receipt.get("assumption_order_sha256")
            != actuation["actuated_full_order_sha256"]
            or receipt.get("assumption_count")
            != actuation["actuated_query_order_count"]
        ):
            raise ExecutionError("native receipt does not prove the dispatched actuation")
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
            "controller_selector_order_sha256": actuation[
                "controller_selector_order_sha256"
            ],
            "policy_full_order_sha256": actuation["policy_full_order_sha256"],
            "actuated_full_order_sha256": actuation["actuated_full_order_sha256"],
            "actuated_query_order_sha256": actuation[
                "actuated_query_order_sha256"
            ],
            "actuated_query_order_count": actuation["actuated_query_order_count"],
            "delta_conflicts": receipt.get("delta_conflicts"),
            "delta_decisions": receipt.get("delta_decisions"),
            "delta_propagations": receipt.get("delta_propagations"),
            "cumulative_conflicts": receipt.get("cumulative_conflicts"),
            "cumulative_decisions": receipt.get("cumulative_decisions"),
            "cumulative_propagations": receipt.get("cumulative_propagations"),
            "resource_boundary": resource,
            "pre_adaptive_control_parity": sequence < controller.ADAPTIVE_START,
            "controller_ingest": ingest,
            "selector_ack": ack,
        }
        attempts.append(attempt)
        if status == 10:
            terminal = {
                "classification": "PUBLIC_8_BLOCK_KEY_RECOVERY",
                "status": 10,
                "sequence": sequence,
                "independent_public_verification": verify_public_sat(
                    receipt.get("key_model_hex")
                ),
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
                "classification": "ADAPTIVE_ASSUMPTION_512_ATTEMPTS_STATUS0",
                "status": 0,
                "sequence": sequence,
            }
        checkpoint = checkpoint_value(
            state=state,
            native_pid=process.pid,
            attempt_count=len(attempts),
            last_attempt=attempt,
            terminal=terminal,
            parity_matched_count=parity_matched_count,
        )
        write_checkpoint(checkpoint)
        if terminal is not None:
            break
    if terminal is None:
        raise ExecutionError("adaptive resident loop ended without a terminal")

    stop_reason = f"o1c0236_terminal_status_{terminal['status']}"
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
    result = result_value(
        state=state,
        terminal=terminal,
        attempts=attempts,
        footer=footer,
        parity_matched_count=parity_matched_count,
        preflight_capsule=preflight_capsule,
        resource_gate=resource_gate,
    )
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
            # Close the command stream only; the native emits an EOF footer and
            # exits itself. No signal, pause, timeout, or forced termination.
            if process.stdin is not None and not process.stdin.closed:
                process.stdin.close()
            process.wait()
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
            raise ExecutionError("--resource-gate is required for launch")
        result = execute(arguments.resource_gate.resolve())
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
