#!/usr/bin/env python3
"""Execute O1C-0152 through the first persistent narrower q1 boundary."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import IO, Mapping


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT / "scratch") not in sys.path:
    sys.path.insert(0, str(ROOT / "scratch"))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))
import persistent_m244_deletion_preflight as target  # noqa: E402


PREFLIGHT = ROOT / "research/O1C0151_PERSISTENT_M244_DELETION_PREFLIGHT_20260722.json"
BINARY = ROOT / "scratch/o1c0149_persistent_m244_reuse/persistent-m244-clause-reuse"
TRANSCRIPT = (
    ROOT / "research/O1C0152_PERSISTENT_M244_DELETION_Q1_20260722_LIVE.jsonl"
)
STDERR = (
    ROOT / "research/O1C0152_PERSISTENT_M244_DELETION_Q1_STDERR_20260722.log"
)
RESULT = ROOT / "research/O1C0152_PERSISTENT_M244_DELETION_Q1_RESULT_20260722.json"

HEADER_SCHEMA = "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
ZERO_MASK_HEX = "00" * 32
MAXIMUM_LINE_BYTES = 1 << 20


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
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise RuntimeError(f"{label} is not an object")
    return value


def integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeError(f"{label} is not an integer")
    return value


def read_object(stream: IO[bytes], label: str) -> tuple[bytes, Mapping[str, object]]:
    raw = stream.readline(MAXIMUM_LINE_BYTES + 1)
    if not raw or len(raw) > MAXIMUM_LINE_BYTES or not raw.endswith(b"\n"):
        raise RuntimeError(f"{label} line is absent, oversized, or incomplete")
    try:
        value = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{label} is not JSON") from exc
    return raw, object_(value, label)


def atomic_create(path: Path, payload: bytes) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        path.chmod(0o444)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def pop_hash(value: Mapping[str, object], field: str, label: str) -> str:
    expected = value.get(field)
    if not isinstance(expected, str):
        raise RuntimeError(f"{label} hash is absent")
    unhashed = dict(value)
    del unhashed[field]
    if sha256_bytes(canonical(unhashed)) != expected:
        raise RuntimeError(f"{label} hash differs")
    return expected


def load_launch() -> tuple[
    Mapping[str, object], Mapping[str, object], Mapping[str, object], list[str]
]:
    envelope = object_(json.loads(PREFLIGHT.read_bytes()), "preflight")
    payload = object_(envelope.get("scientific_payload"), "scientific payload")
    if (
        envelope.get("attempt_id") != "O1C-0151"
        or envelope.get("decision") != "GO"
        or sha256_bytes(canonical(payload)) != envelope.get("scientific_payload_sha256")
    ):
        raise RuntimeError("preflight envelope differs")
    action = object_(payload.get("next_action"), "next action")
    pop_hash(action, "action_sha256", "action")
    launch = object_(action.get("launch_spec"), "launch spec")
    pop_hash(launch, "launch_spec_sha256", "launch")
    expected_q1 = target.derive_q1_semantics()
    expected_launch = target.build_launch_spec(expected_q1)
    implementation = object_(payload.get("implementation"), "implementation")
    executor = object_(implementation.get("executor"), "executor implementation")
    if (
        action.get("action_id") != "PERSISTENT_M244_FIRST_128_DELETION"
        or action.get("q1_semantics") != expected_q1
        or launch.get("successor_attempt_id") != "O1C-0152"
        or launch != expected_launch
        or executor.get("sha256") != sha256_path(Path(__file__))
    ):
        raise RuntimeError("sealed q1 action differs")
    raw_argv = launch.get("semantic_argv")
    if not isinstance(raw_argv, list) or any(not isinstance(item, str) for item in raw_argv):
        raise RuntimeError("semantic argv differs")
    return envelope, action, launch, list(raw_argv)


def absolute_command(semantic_argv: list[str], control_read: int) -> list[str]:
    command = list(semantic_argv)
    command[0] = str(ROOT / command[0])
    for option in ("--cnf", "--feed-order", "--live-order", "--order-metadata"):
        index = command.index(option) + 1
        command[index] = str(ROOT / command[index])
    boundary_index = command.index("<BOUNDARY_CONTROL_FD>")
    command[boundary_index] = str(control_read)
    return command


def mask_is_subset(child_hex: str, parent_hex: str) -> bool:
    try:
        child = bytes.fromhex(child_hex)
        parent = bytes.fromhex(parent_hex)
    except ValueError as exc:
        raise RuntimeError("native mask is malformed") from exc
    return len(child) == len(parent) == 32 and all(
        child_byte & ~parent_byte == 0
        for child_byte, parent_byte in zip(child, parent, strict=True)
    )


def mask_width(mask_hex: str) -> int:
    try:
        mask = bytes.fromhex(mask_hex)
    except ValueError as exc:
        raise RuntimeError("native mask is malformed") from exc
    if len(mask) != 32:
        raise RuntimeError("native mask length differs")
    return sum(byte.bit_count() for byte in mask)


def verify_public_sat(model_hex: object) -> dict[str, object]:
    if (
        not isinstance(model_hex, str)
        or len(model_hex) != 64
        or any(character not in "0123456789abcdef" for character in model_hex)
    ):
        raise RuntimeError("SAT key model encoding differs")
    model = bytes.fromhex(model_hex)
    candidate = bytes.fromhex(target.CANDIDATE_HEX)
    query_mask = bytes.fromhex(target.Q1_QUERY_MASK_HEX)
    for bit in range(256):
        if query_mask[bit // 8] & (1 << (bit % 8)):
            if (model[bit // 8] ^ candidate[bit // 8]) & (1 << (bit % 8)):
                raise RuntimeError("SAT model violates q1 public assumptions")

    import full256_k44_assumption_core_screen as predecessor
    from o1_crypto_lab.chacha_trace import chacha20_blocks

    _publication, public = predecessor._load_public()  # noqa: SLF001
    recomputed = chacha20_blocks(
        model,
        public.counter_schedule[0],
        public.nonce,
        public.block_count,
    )
    if recomputed != public.output_blocks:
        raise RuntimeError("SAT model failed public eight-block ChaCha20 verification")
    return {
        "verification": "PASS",
        "method": "independent public eight-block ChaCha20 recomputation",
        "public_view_sha256": public.digest(),
        "key_sha256": sha256_bytes(model),
        "historical_reveal_read": False,
    }


def validate_q0(
    header: Mapping[str, object], query: Mapping[str, object]
) -> dict[str, int]:
    if (
        header.get("schema") != HEADER_SCHEMA
        or header.get("candidate_hex") != target.CANDIDATE_HEX
        or header.get("initial_mask_hex") != target.M244_MASK_HEX
        or header.get("initial_width") != 244
        or header.get("query_limit") != 512
        or header.get("conflict_limit_per_query") != 4096
        or header.get("feed_order_sha256") != target.FEED_ORDER_SHA256
        or header.get("initial_scheduler_generation") != target.FROZEN_GENERATION
        or header.get("initial_scheduler_order_sha256")
        != target.FROZEN_ORDER_SHA256
        or header.get("state_lifecycle")
        != "single-process-persistent-core-and-learned-clauses"
        or header.get("scientific_timeout") is not None
        or query.get("schema") != QUERY_SCHEMA
        or query.get("query_ordinal") != 0
        or query.get("phase") != "core_feed"
        or query.get("block_size") is not None
        or query.get("query_mask_hex") != target.M244_MASK_HEX
        or query.get("query_width") != 244
        or query.get("status") != 20
        or query.get("result_core_mask_hex") != target.M244_MASK_HEX
        or query.get("result_core_width") != 244
        or query.get("active_width_after") != 244
        or query.get("accepted") is not False
        or query.get("scheduler_generation") != target.FROZEN_GENERATION
        or query.get("scheduler_order_sha256") != target.FROZEN_ORDER_SHA256
    ):
        raise RuntimeError("persistent injected q0 reactivation differs")
    return {
        "conflicts": integer(query.get("delta_conflicts"), "q0 conflicts"),
        "decisions": integer(query.get("delta_decisions"), "q0 decisions"),
        "propagations": integer(query.get("delta_propagations"), "q0 propagations"),
        "wall_microseconds": integer(
            query.get("wall_microseconds"), "q0 wall microseconds"
        ),
    }


def validate_q1(query: Mapping[str, object]) -> tuple[int, str, int]:
    status = integer(query.get("status"), "q1 status")
    result_mask = str(query.get("result_core_mask_hex"))
    result_width = integer(query.get("result_core_width"), "q1 result width")
    if (
        query.get("schema") != QUERY_SCHEMA
        or query.get("query_ordinal") != 1
        or query.get("phase") != "chunk_deletion"
        or query.get("block_size") != target.Q1_BLOCK_SIZE
        or query.get("attempted_drop_mask_hex") != target.Q1_DROP_MASK_HEX
        or query.get("query_mask_hex") != target.Q1_QUERY_MASK_HEX
        or query.get("query_width") != target.Q1_QUERY_WIDTH
        or query.get("scheduler_generation") != target.FROZEN_GENERATION
        or query.get("scheduler_order_sha256") != target.FROZEN_ORDER_SHA256
        or status not in (0, 10, 20)
    ):
        raise RuntimeError("first persistent q1 deletion semantics differ")
    if status == 20:
        if (
            not mask_is_subset(result_mask, target.Q1_QUERY_MASK_HEX)
            or mask_width(result_mask) != result_width
            or not 0 < result_width <= target.Q1_QUERY_WIDTH
            or result_width >= 244
            or query.get("accepted") is not True
            or query.get("active_width_after") != result_width
            or query.get("key_model_hex") is not None
        ):
            raise RuntimeError("q1 status20 exact subset/active-shrink contract differs")
    elif (
        result_mask != ZERO_MASK_HEX
        or result_width != 0
        or query.get("accepted") is not False
        or query.get("active_width_after") != 244
    ):
        raise RuntimeError("q1 non-UNSAT no-shrink contract differs")
    if status == 0:
        conflicts = integer(query.get("delta_conflicts"), "q1 conflicts")
        if conflicts < 4096 or query.get("key_model_hex") is not None:
            raise RuntimeError("q1 status0 telemetry contract differs")
    if status == 10 and query.get("key_model_hex") is None:
        raise RuntimeError("q1 SAT model is absent")
    return status, result_mask, result_width


def main() -> int:
    if any(path.exists() for path in (TRANSCRIPT, STDERR, RESULT)):
        raise RuntimeError("O1C-0152 output already exists")
    sealed_paths = (
        (BINARY, target.REUSED_BINARY_SHA256, "binary"),
        (target.REUSED_SOURCE, target.REUSED_SOURCE_SHA256, "native source"),
        (ROOT / target.base.CNF, target.base.CNF_SHA256, "scientific CNF"),
        (ROOT / target.base.FEED_ORDER, target.FEED_ORDER_SHA256, "feed order"),
        (target.FROZEN_ORDER, target.FROZEN_ORDER_SHA256, "frozen selector order"),
        (
            target.FROZEN_METADATA,
            target.FROZEN_METADATA_SHA256,
            "frozen selector metadata",
        ),
    )
    for path, expected, label in sealed_paths:
        if not path.is_file() or path.is_symlink() or sha256_path(path) != expected:
            raise RuntimeError(f"{label} seal differs")
    injected_clause = target.base.clause_from_mask(
        bytes.fromhex(target.CANDIDATE_HEX), bytes.fromhex(target.M244_MASK_HEX)
    )
    if target.base.clause_sha256(injected_clause) != target.M244_SHA256:
        raise RuntimeError("injected M244 clause seal differs")
    envelope, action, launch, semantic_argv = load_launch()
    if semantic_argv[0] != str(BINARY.relative_to(ROOT)):
        raise RuntimeError("launch binary path differs")

    control_read, control_write = os.pipe()
    process: subprocess.Popen[bytes] | None = None
    header_raw = b""
    q0_raw = b""
    q1_raw = b""
    stderr_raw = b""
    return_code: int | None = None
    started = time.perf_counter()
    sat_verification: dict[str, object] | None = None
    exact_gain: dict[str, object] | None = None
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
            raise RuntimeError("native pipes are unavailable")
        header_raw, header = read_object(process.stdout, "native header")
        q0_raw, q0 = read_object(process.stdout, "native q0")
        q0_metrics = validate_q0(header, q0)

        if os.write(control_write, b"c") != 1:
            raise RuntimeError("q0-to-q1 boundary continuation differs")
        q1_raw, q1 = read_object(process.stdout, "native q1")
        status, result_mask, result_width = validate_q1(q1)
        if status == 20:
            exact_gain = target.exact_gain_against_attic(result_mask)
            marginal_gain = integer(
                exact_gain.get("marginal_new_keys"), "q1 exact marginal gain"
            )
            if marginal_gain <= 0:
                raise RuntimeError("q1 status20 has no exact marginal gain")
        elif status == 10:
            sat_verification = verify_public_sat(q1.get("key_model_hex"))

        process.terminate()
        return_code = process.wait(timeout=10)
        stderr_raw = process.stderr.read()
        if return_code != -15 or stderr_raw:
            raise RuntimeError(f"safe-boundary termination differs: {return_code}")
    finally:
        if control_read >= 0:
            os.close(control_read)
        os.close(control_write)
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)

    transcript = header_raw + q0_raw + q1_raw
    atomic_create(TRANSCRIPT, transcript)
    atomic_create(STDERR, stderr_raw)
    q1_metrics = {
        "conflicts": integer(q1.get("delta_conflicts"), "q1 conflicts"),
        "decisions": integer(q1.get("delta_decisions"), "q1 decisions"),
        "propagations": integer(q1.get("delta_propagations"), "q1 propagations"),
        "wall_microseconds": integer(
            q1.get("wall_microseconds"), "q1 wall microseconds"
        ),
    }
    result = {
        "schema": "o1c0152-persistent-m244-first-deletion-q1-result-v1",
        "attempt_id": "O1C-0152",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "status": status,
        "q0_reactivation": {
            "same_M244_confirmed": True,
            "metrics": q0_metrics,
            "query": q0,
        },
        "q1": q1,
        "q1_metrics": q1_metrics,
        "status20_exact_gain": exact_gain,
        "status20_subset_relation": (
            {
                "strict_subset_of_active_M244": True,
                "subset_of_q1_query": True,
                "further_strict_subset_of_q1_query": (
                    result_width < target.Q1_QUERY_WIDTH
                ),
            }
            if status == 20
            else None
        ),
        "status10_public_verification": sat_verification,
        "status0_telemetry": q1_metrics if status == 0 else None,
        "execution": {
            "native_pid": process.pid if process is not None else None,
            "native_return_code": return_code,
            "query_count_executed": 2,
            "boundary_commands_written": 1,
            "query_two_started": False,
            "termination_point": "native q1 emit safe boundary",
            "wall_seconds_including_load": time.perf_counter() - started,
            "scientific_wall_timeout_seconds": None,
            "cleanup_wait_timeout_seconds_after_sigterm": 10,
            "same_solver_instance_q0_to_q1": True,
            "semantic_argv": semantic_argv,
        },
        "selection": {
            "source_attempt_id": "O1C-0151",
            "action_id": action["action_id"],
            "action_sha256": action["action_sha256"],
            "launch_spec_sha256": launch["launch_spec_sha256"],
            "q1_attempted_drop_mask_hex": target.Q1_DROP_MASK_HEX,
            "q1_query_mask_hex": target.Q1_QUERY_MASK_HEX,
            "q1_query_width": target.Q1_QUERY_WIDTH,
            "selector_generation": target.FROZEN_GENERATION,
            "selector_order_sha256": target.FROZEN_ORDER_SHA256,
        },
        "artifacts": {
            "binary_sha256": target.REUSED_BINARY_SHA256,
            "cnf_sha256": target.base.CNF_SHA256,
            "preflight_sha256": sha256_path(PREFLIGHT),
            "executor_sha256": sha256_path(Path(__file__)),
            "frozen_order_sha256": target.FROZEN_ORDER_SHA256,
            "frozen_metadata_sha256": target.FROZEN_METADATA_SHA256,
            "transcript_sha256": sha256_bytes(transcript),
            "stderr_sha256": sha256_bytes(stderr_raw),
            "result_direct_clause_sha256": (
                exact_gain["direct_clause_sha256"] if exact_gain else None
            ),
            "injected_clause_sha256": target.M244_SHA256,
        },
        "claim_boundary": {
            "historical_target_or_reveal_consumed": False,
            "new_exact_gain_claimed": status == 20,
            "new_exact_gain_keys": (
                exact_gain["marginal_new_keys"] if exact_gain else 0
            ),
            "key_recovery_claimed": status == 10,
            "key_recovery_publicly_verified": status == 10,
            "status0_is_telemetry_only": status == 0,
        },
    }
    payload = canonical(result) + b"\n"
    atomic_create(RESULT, payload)
    sys.stdout.buffer.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
