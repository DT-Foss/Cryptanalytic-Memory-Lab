#!/usr/bin/env python3
"""Run one resident native proof process with receipt-before-command O1 ACKs."""

from __future__ import annotations

import hashlib
import json
import os
import select
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import IO, Mapping, Sequence


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import resident_proof_loop_preflight as target  # noqa: E402


PREFLIGHT = ROOT / "research/O1C0154_RESIDENT_PROOF_LOOP_PREFLIGHT_20260722.json"
TRANSCRIPT = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl"
STDERR = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_STDERR_20260722.log"
CHECKPOINT = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_CHECKPOINT_20260722.json"
PID_RECORD = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_PID_20260722.json"
RESULT = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_RESULT_20260722.json"
ACTIVE_ORDER = ROOT / "research/O1C0155_RESIDENT_SELECTOR_ORDER_20260722.txt"
ACTIVE_METADATA = ROOT / "research/O1C0155_RESIDENT_SELECTOR_CURRENT_20260722.json"
STOP_FILE = ROOT / "research/O1C0155_RESIDENT_PROOF_LOOP_STOP_AT_BOUNDARY"

SHARED_CHECKPOINT = (
    ROOT / "research/O1C0128_LIVING_CORE_SELECTOR_CHECKPOINT_20260722.json"
)
SHARED_ORDER = ROOT / "research/O1C0128_LIVING_CORE_SELECTOR_ORDER_20260722.txt"
SHARED_CURRENT = (
    ROOT / "research/O1C0128_LIVING_CORE_SELECTOR_CURRENT_20260722.json"
)
SOURCE_KEY = "research/O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl"

HEADER_SCHEMA = "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
FOOTER_SCHEMA = "o1-256-cadical-core-shrinker-footer-v1"
ORDER_SCHEMA = "o1-256-living-core-selector-order-v1"
MAXIMUM_LINE_BYTES = 1 << 20
ZERO_MASK_HEX = "00" * 32


class ResidentLoopError(RuntimeError):
    """A seal, native row, selector ACK, or boundary transaction differs."""


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ResidentLoopError(f"{label} is not an object")
    return value


def integer(value: object, label: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ResidentLoopError(f"{label} is not an integer")
    return value


def atomic_bytes(path: Path, payload: bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def atomic_json(path: Path, value: object) -> None:
    atomic_bytes(path, canonical(value) + b"\n")


def strict_json(path: Path, label: str) -> Mapping[str, object]:
    try:
        value = json.loads(path.read_bytes())
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ResidentLoopError(f"{label} is unavailable or invalid") from exc
    return object_(value, label)


def read_row(stream: IO[bytes], label: str) -> tuple[bytes, Mapping[str, object]]:
    raw = stream.readline(MAXIMUM_LINE_BYTES + 1)
    if not raw or len(raw) > MAXIMUM_LINE_BYTES or not raw.endswith(b"\n"):
        raise ResidentLoopError(f"{label} is absent, oversized, or incomplete")
    try:
        value = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ResidentLoopError(f"{label} is not JSON") from exc
    return raw, object_(value, label)


def append_fsync(handle: IO[bytes], raw: bytes) -> tuple[int, int]:
    handle.write(raw)
    handle.flush()
    os.fsync(handle.fileno())
    return handle.tell(), raw.count(b"\n")


def mask_width(mask_hex: object, label: str) -> int:
    if not isinstance(mask_hex, str):
        raise ResidentLoopError(f"{label} is not a mask")
    try:
        payload = bytes.fromhex(mask_hex)
    except ValueError as exc:
        raise ResidentLoopError(f"{label} is malformed") from exc
    if len(payload) != 32:
        raise ResidentLoopError(f"{label} length differs")
    return sum(byte.bit_count() for byte in payload)


def mask_subset(child_hex: object, parent_hex: object) -> bool:
    if not isinstance(child_hex, str) or not isinstance(parent_hex, str):
        return False
    try:
        child = bytes.fromhex(child_hex)
        parent = bytes.fromhex(parent_hex)
    except ValueError:
        return False
    return len(child) == len(parent) == 32 and all(
        left & ~right == 0 for left, right in zip(child, parent, strict=True)
    )


def validate_header(row: Mapping[str, object], generation: int, order_sha: str) -> None:
    if (
        row.get("schema") != HEADER_SCHEMA
        or row.get("candidate_hex") != target.CANDIDATE_HEX
        or row.get("initial_mask_hex") != target.M244_MASK_HEX
        or row.get("initial_width") != 244
        or row.get("query_limit") != 512
        or row.get("conflict_limit_per_query") != 4096
        or row.get("feed_order_sha256") != target.FEED_ORDER_SHA256
        or row.get("initial_scheduler_generation") != generation
        or row.get("initial_scheduler_order_sha256") != order_sha
        or row.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
        or row.get("scientific_timeout") is not None
    ):
        raise ResidentLoopError("resident native header differs")


def validate_query(row: Mapping[str, object], expected_ordinal: int) -> int:
    status = integer(row.get("status"), "query status")
    query_width = integer(row.get("query_width"), "query width")
    result_width = integer(row.get("result_core_width"), "result width")
    active_width = integer(row.get("active_width_after"), "active width")
    query_mask = row.get("query_mask_hex")
    result_mask = row.get("result_core_mask_hex")
    if (
        row.get("schema") != QUERY_SCHEMA
        or row.get("query_ordinal") != expected_ordinal
        or status not in (0, 10, 20)
        or mask_width(query_mask, "query mask") != query_width
        or mask_width(result_mask, "result mask") != result_width
        or active_width > 256
        or not isinstance(row.get("scheduler_generation"), int)
        or not isinstance(row.get("scheduler_order_sha256"), str)
    ):
        raise ResidentLoopError("resident query structure differs")
    if expected_ordinal == 0 and (
        row.get("phase") != "core_feed"
        or query_mask != target.M244_MASK_HEX
        or query_width != 244
        or status != 20
        or result_mask != target.M244_MASK_HEX
        or result_width != 244
        or active_width != 244
    ):
        raise ResidentLoopError("injected q0 reactivation differs")
    if status == 20:
        if (
            not mask_subset(result_mask, query_mask)
            or result_width <= 0
            or result_width > query_width
            or row.get("accepted") is not (expected_ordinal > 0)
            or row.get("key_model_hex") is not None
        ):
            raise ResidentLoopError("resident exact-core result differs")
    elif (
        result_mask != ZERO_MASK_HEX
        or result_width != 0
        or row.get("accepted") is not False
    ):
        raise ResidentLoopError("resident non-UNSAT result differs")
    if status == 0 and integer(row.get("delta_conflicts"), "query conflicts") < 4096:
        raise ResidentLoopError("resident UNKNOWN did not exhaust its boundary")
    if status == 10 and not isinstance(row.get("key_model_hex"), str):
        raise ResidentLoopError("resident SAT model is absent")
    return status


def coherent_shared_snapshot() -> tuple[bytes, Mapping[str, object]]:
    while True:
        before = SHARED_CURRENT.read_bytes()
        order = SHARED_ORDER.read_bytes()
        after = SHARED_CURRENT.read_bytes()
        if before != after:
            continue
        try:
            metadata = object_(json.loads(after), "shared selector metadata")
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ResidentLoopError("shared selector metadata is invalid") from exc
        if (
            metadata.get("schema") != ORDER_SCHEMA
            or metadata.get("order_sha256") != sha256_bytes(order)
            or not isinstance(metadata.get("generation"), int)
        ):
            time.sleep(0.01)
            continue
        values = order.decode("ascii").splitlines()
        if len(values) != 256 or {int(value) for value in values} != set(range(1, 257)):
            raise ResidentLoopError("shared selector order differs")
        return order, metadata


def publish_private_snapshot() -> tuple[int, str]:
    order, metadata = coherent_shared_snapshot()
    atomic_bytes(ACTIVE_ORDER, order)
    atomic_bytes(ACTIVE_METADATA, canonical(metadata) + b"\n")
    return integer(metadata.get("generation"), "selector generation"), str(
        metadata.get("order_sha256")
    )


def wait_for_receipt_ack(offset: int, minimum_generation: int) -> tuple[int, str]:
    last_notice = time.monotonic()
    while True:
        checkpoint = strict_json(SHARED_CHECKPOINT, "living selector checkpoint")
        sources = object_(checkpoint.get("sources"), "living selector sources")
        cursor_value = sources.get(SOURCE_KEY)
        if isinstance(cursor_value, Mapping):
            cursor = object_(cursor_value, "resident source cursor")
            consumed = integer(cursor.get("offset"), "resident source offset")
            generation = integer(checkpoint.get("generation"), "selector generation")
            if consumed >= offset and generation > minimum_generation:
                private_generation, order_sha = publish_private_snapshot()
                if private_generation != generation:
                    continue
                return generation, order_sha
        if time.monotonic() - last_notice >= 30.0:
            print(
                json.dumps(
                    {
                        "event": "awaiting_o1_receipt_ack",
                        "required_offset": offset,
                        "minimum_generation": minimum_generation,
                        "at": now(),
                    },
                    separators=(",", ":"),
                ),
                flush=True,
            )
            last_notice = time.monotonic()
        time.sleep(0.05)


def checkpoint(
    *,
    status: str,
    native_pid: int,
    query_ordinal: int,
    transcript_offset: int,
    selector_generation: int,
    selector_order_sha256: str,
    last_query: Mapping[str, object] | None,
    boundary_commands: int,
) -> None:
    atomic_json(
        CHECKPOINT,
        {
            "schema": "o1c0155-resident-proof-loop-checkpoint-v1",
            "attempt_id": "O1C-0155",
            "updated_at": now(),
            "status": status,
            "native_pid": native_pid,
            "query_ordinal": query_ordinal,
            "transcript_offset": transcript_offset,
            "selector_generation": selector_generation,
            "selector_order_sha256": selector_order_sha256,
            "boundary_commands_written": boundary_commands,
            "last_query": last_query,
            "wall_timeout_seconds": None,
            "target_or_reveal_consumed": False,
        },
    )


def load_launch() -> list[str]:
    envelope = strict_json(PREFLIGHT, "O1C-0154 preflight")
    payload = object_(envelope.get("scientific_payload"), "scientific payload")
    implementation = object_(payload.get("implementation"), "implementation")
    controller = object_(implementation.get("controller"), "controller artifact")
    launch = object_(payload.get("launch_spec"), "launch spec")
    if (
        envelope.get("attempt_id") != "O1C-0154"
        or envelope.get("decision") != "GO"
        or sha256_bytes(canonical(payload)) != envelope.get("scientific_payload_sha256")
        or controller.get("sha256") != sha256_path(Path(__file__))
        or launch.get("successor_attempt_id") != "O1C-0155"
    ):
        raise ResidentLoopError("resident preflight differs")
    raw = launch.get("semantic_argv")
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        raise ResidentLoopError("resident semantic argv differs")
    return list(raw)


def absolute_command(semantic_argv: Sequence[str], control_read: int) -> list[str]:
    command = list(semantic_argv)
    command[0] = str(ROOT / command[0])
    for option in ("--cnf", "--feed-order", "--live-order", "--order-metadata"):
        index = command.index(option) + 1
        command[index] = str(ROOT / command[index])
    command[command.index("<BOUNDARY_CONTROL_FD>")] = str(control_read)
    return command


def drain_stderr(stream: IO[bytes], handle: IO[bytes]) -> None:
    while block := stream.read(65536):
        handle.write(block)
        handle.flush()
        os.fsync(handle.fileno())


def boundary_hold(reason: str) -> str:
    print(
        json.dumps(
            {
                "event": "resident_boundary_hold",
                "reason": reason,
                "commands": ["continue", "stop"],
                "at": now(),
            },
            separators=(",", ":"),
        ),
        flush=True,
    )
    while True:
        if STOP_FILE.exists():
            return "stop"
        readable, _, _ = select.select([sys.stdin], [], [], 1.0)
        if readable:
            command = sys.stdin.readline().strip().lower()
            if command in {"continue", "stop"}:
                return command


def run() -> int:
    outputs = (
        TRANSCRIPT,
        STDERR,
        CHECKPOINT,
        PID_RECORD,
        RESULT,
        ACTIVE_ORDER,
        ACTIVE_METADATA,
    )
    if any(path.exists() for path in outputs):
        raise ResidentLoopError("O1C-0155 lineage already exists")
    if STOP_FILE.exists():
        raise ResidentLoopError("resident stop file already exists")
    for path, expected, label in target.SEALED_INPUTS:
        if not path.is_file() or path.is_symlink() or sha256_path(path) != expected:
            raise ResidentLoopError(f"{label} seal differs")
    semantic_argv = load_launch()
    initial_generation, initial_order_sha = publish_private_snapshot()
    control_read, control_write = os.pipe()
    process: subprocess.Popen[bytes] | None = None
    stop_requested = False

    def request_stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    started = time.perf_counter()
    boundary_commands = 0
    query_ordinal = -1
    transcript_offset = 0
    selector_generation = initial_generation
    selector_order_sha = initial_order_sha
    terminal_reason = "native_exit"
    last_query: Mapping[str, object] | None = None
    native_return_code: int | None = None
    with TRANSCRIPT.open("xb") as transcript, STDERR.open("xb") as stderr_handle:
        try:
            process = subprocess.Popen(
                absolute_command(semantic_argv, control_read),
                cwd=ROOT,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=(control_read,),
                start_new_session=True,
            )
            os.close(control_read)
            control_read = -1
            if process.stdout is None or process.stderr is None:
                raise ResidentLoopError("native pipes are unavailable")
            stderr_thread = threading.Thread(
                target=drain_stderr,
                args=(process.stderr, stderr_handle),
                daemon=True,
            )
            stderr_thread.start()
            atomic_json(
                PID_RECORD,
                {
                    "schema": "o1c0155-resident-proof-loop-process-v1",
                    "attempt_id": "O1C-0155",
                    "pid": process.pid,
                    "controller_pid": os.getpid(),
                    "started_at": now(),
                    "status": "running",
                    "wall_timeout_seconds": None,
                },
            )
            header_raw, header = read_row(process.stdout, "native header")
            validate_header(header, initial_generation, initial_order_sha)
            transcript_offset, _ = append_fsync(transcript, header_raw)
            while True:
                raw, row = read_row(process.stdout, f"native q{query_ordinal + 1}")
                if row.get("schema") == FOOTER_SCHEMA:
                    transcript_offset, _ = append_fsync(transcript, raw)
                    terminal_reason = "native_footer"
                    break
                query_ordinal += 1
                status = validate_query(row, query_ordinal)
                last_query = row
                transcript_offset, _ = append_fsync(transcript, raw)
                selector_generation, selector_order_sha = wait_for_receipt_ack(
                    transcript_offset, selector_generation
                )
                checkpoint(
                    status="boundary",
                    native_pid=process.pid,
                    query_ordinal=query_ordinal,
                    transcript_offset=transcript_offset,
                    selector_generation=selector_generation,
                    selector_order_sha256=selector_order_sha,
                    last_query=row,
                    boundary_commands=boundary_commands,
                )
                if stop_requested or STOP_FILE.exists():
                    terminal_reason = "graceful_boundary_stop"
                    break
                if status in (10, 20) and query_ordinal > 0:
                    command = boundary_hold("sat" if status == 10 else "exact_gain")
                    if command == "stop":
                        terminal_reason = "operator_boundary_stop"
                        break
                if os.write(control_write, b"c") != 1:
                    raise ResidentLoopError("native continuation write differs")
                boundary_commands += 1
                checkpoint(
                    status="continued",
                    native_pid=process.pid,
                    query_ordinal=query_ordinal,
                    transcript_offset=transcript_offset,
                    selector_generation=selector_generation,
                    selector_order_sha256=selector_order_sha,
                    last_query=row,
                    boundary_commands=boundary_commands,
                )
            if process.poll() is None:
                process.terminate()
            native_return_code = process.wait(timeout=10)
            stderr_thread.join(timeout=10)
        finally:
            if control_read >= 0:
                os.close(control_read)
            os.close(control_write)
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=10)
    result = {
        "schema": "o1c0155-resident-proof-loop-result-v1",
        "attempt_id": "O1C-0155",
        "recorded_at": now(),
        "terminal_reason": terminal_reason,
        "native_pid": process.pid if process else None,
        "native_return_code": native_return_code,
        "queries_completed": query_ordinal + 1,
        "boundary_commands_written": boundary_commands,
        "last_query": last_query,
        "selector_generation": selector_generation,
        "selector_order_sha256": selector_order_sha,
        "transcript_sha256": sha256_path(TRANSCRIPT),
        "stderr_sha256": sha256_path(STDERR),
        "wall_seconds": time.perf_counter() - started,
        "scientific_wall_timeout_seconds": None,
        "target_or_reveal_consumed": False,
    }
    atomic_json(RESULT, result)
    checkpoint(
        status="terminal",
        native_pid=process.pid if process else -1,
        query_ordinal=query_ordinal,
        transcript_offset=TRANSCRIPT.stat().st_size,
        selector_generation=selector_generation,
        selector_order_sha256=selector_order_sha,
        last_query=last_query,
        boundary_commands=boundary_commands,
    )
    print(json.dumps(result, sort_keys=True, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
