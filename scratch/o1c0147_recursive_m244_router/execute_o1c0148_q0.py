#!/usr/bin/env python3
"""Execute exactly the O1C-0148 q0 selected by the continued O1 state."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import IO


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RESEARCH = ROOT / "research"
NATIVE = ROOT / "scratch/o1c0132_live_adaptive_core/cadical-live-adaptive-core-shrinker"
CNF = ROOT / "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
FEED_ORDER = ROOT / "scratch/o1c0127_dual_order_width246/feed_order_natural.txt"
LIVE_ORDER = RESEARCH / "O1C0128_LIVING_CORE_SELECTOR_ORDER_20260722.txt"
ORDER_METADATA = RESEARCH / "O1C0128_LIVING_CORE_SELECTOR_CURRENT_20260722.json"
PREFLIGHT = RESEARCH / "O1C0147_RECURSIVE_M244_ROUTER_PREFLIGHT_20260722.json"
TRANSCRIPT = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_20260722_LIVE.jsonl"
STDERR = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_STDERR_20260722.log"
RESULT = RESEARCH / "O1C0148_RECURSIVE_M244_Q0_RESULT_20260722.json"

NATIVE_SHA256 = "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
PREFLIGHT_SHA256 = "18be532d96203f9939507503a2a67ebd72117233df373aca11ce5dffdecbcb0e"
LAUNCH_SPEC_SHA256 = "11534765eb021386d2f1adcb75cd3fc3c894ff876fb8a164e5790c735ae88672"
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
INITIAL_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
EXPECTED_QUERY_CLAUSE_SHA256 = (
    "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
)
HEADER_SCHEMA = "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
MAXIMUM_LINE_BYTES = 1 << 20


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def read_object(stream: IO[bytes], label: str) -> tuple[bytes, dict[str, object]]:
    raw = stream.readline(MAXIMUM_LINE_BYTES + 1)
    if not raw or len(raw) > MAXIMUM_LINE_BYTES or not raw.endswith(b"\n"):
        raise RuntimeError(f"{label} line is absent, oversized, or incomplete")
    try:
        value = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise RuntimeError(f"{label} is not strict JSON") from error
    if not isinstance(value, dict):
        raise RuntimeError(f"{label} is not an object")
    return raw, value


def require_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeError(f"{label} is not an integer")
    return value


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


def mask_to_clause_sha256(mask_hex: str, candidate_hex: str) -> str:
    mask = bytes.fromhex(mask_hex)
    candidate = bytes.fromhex(candidate_hex)
    literals: list[int] = []
    for bit in range(256):
        if (mask[bit // 8] >> (bit % 8)) & 1:
            value = (candidate[bit // 8] >> (bit % 8)) & 1
            literals.append(-(bit + 1) if value else bit + 1)
    return sha256_bytes(canonical(sorted(literals, key=abs)))


def mask_width(mask_hex: str) -> int:
    mask = bytes.fromhex(mask_hex)
    if len(mask) != 32:
        raise RuntimeError("result mask is not 256 bits")
    return sum(byte.bit_count() for byte in mask)


def mask_is_subset(candidate_hex: str, parent_hex: str) -> bool:
    candidate = bytes.fromhex(candidate_hex)
    parent = bytes.fromhex(parent_hex)
    if len(candidate) != 32 or len(parent) != 32:
        raise RuntimeError("mask subset operands are not 256 bits")
    return all((child & ~outer) == 0 for child, outer in zip(candidate, parent))


def verify_preflight_contract() -> None:
    if sha256_path(PREFLIGHT) != PREFLIGHT_SHA256:
        raise RuntimeError("O1C-0147 preflight seal differs")
    preflight = json.loads(PREFLIGHT.read_bytes())
    if not isinstance(preflight, dict):
        raise RuntimeError("O1C-0147 preflight is not an object")
    payload = preflight.get("scientific_payload")
    if not isinstance(payload, dict):
        raise RuntimeError("O1C-0147 scientific payload differs")
    action = payload.get("next_action")
    if not isinstance(action, dict):
        raise RuntimeError("O1C-0147 next action differs")
    specification = action.get("launch_spec")
    if not isinstance(specification, dict):
        raise RuntimeError("O1C-0147 launch spec differs")
    transaction = specification.get("q0_transaction")
    if not isinstance(transaction, dict):
        raise RuntimeError("O1C-0147 q0 transaction differs")
    if (
        preflight.get("decision") != "GO"
        or action.get("action_id") != "RECURSIVE_DISTILL_M244"
        or specification.get("launch_spec_sha256") != LAUNCH_SPEC_SHA256
        or specification.get("successor_attempt_id") != "O1C-0148"
        or transaction.get("candidate_key_hex") != CANDIDATE_HEX
        or transaction.get("query_mask_hex") != INITIAL_MASK_HEX
        or transaction.get("query_clause_sha256") != EXPECTED_QUERY_CLAUSE_SHA256
    ):
        raise RuntimeError("O1C-0147 selected transaction contract differs")


def main() -> int:
    if any(path.exists() for path in (TRANSCRIPT, STDERR, RESULT)):
        raise RuntimeError("O1C-0148 output already exists")
    if sha256_path(NATIVE) != NATIVE_SHA256:
        raise RuntimeError("native seal differs")
    if sha256_path(CNF) != CNF_SHA256:
        raise RuntimeError("CNF seal differs")
    verify_preflight_contract()

    control_read, control_write = os.pipe()
    process: subprocess.Popen[bytes] | None = None
    header_raw = b""
    query_raw = b""
    stderr_raw = b""
    started = time.perf_counter()
    return_code: int | None = None
    command: list[str] = []
    try:
        command = [
            str(NATIVE),
            "--cnf",
            str(CNF),
            "--candidate-hex",
            CANDIDATE_HEX,
            "--initial-mask-hex",
            INITIAL_MASK_HEX,
            "--feed-order",
            str(FEED_ORDER),
            "--live-order",
            str(LIVE_ORDER),
            "--order-metadata",
            str(ORDER_METADATA),
            "--conflict-limit",
            "4096",
            "--query-limit",
            "512",
            "--seed",
            "0",
            "--boundary-control-fd",
            str(control_read),
        ]
        process = subprocess.Popen(
            command,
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
        query_raw, query = read_object(process.stdout, "native query zero")

        if (
            header.get("schema") != HEADER_SCHEMA
            or header.get("candidate_hex") != CANDIDATE_HEX
            or header.get("initial_mask_hex") != INITIAL_MASK_HEX
            or header.get("initial_width") != 244
            or header.get("query_limit") != 512
            or header.get("conflict_limit_per_query") != 4096
            or header.get("target_or_reveal_consumed") is not False
        ):
            raise RuntimeError("native header contract differs")
        if (
            query.get("schema") != QUERY_SCHEMA
            or query.get("query_ordinal") != 0
            or query.get("phase") != "core_feed"
            or query.get("query_mask_hex") != INITIAL_MASK_HEX
            or query.get("query_width") != 244
        ):
            raise RuntimeError("native query-zero contract differs")

        # The complete q0 row has been emitted; the native process is blocked in
        # the inherited boundary read, so terminating here cannot start q1.
        process.terminate()
        return_code = process.wait(timeout=10)
        stderr_raw = process.stderr.read()
        if return_code != -15 or stderr_raw:
            raise RuntimeError(
                f"safe-boundary termination differs: rc={return_code}, "
                f"stderr={stderr_raw!r}"
            )
    finally:
        if control_read >= 0:
            os.close(control_read)
        os.close(control_write)
        if process is not None and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)

    transcript = header_raw + query_raw
    atomic_create(TRANSCRIPT, transcript)
    atomic_create(STDERR, stderr_raw)
    result_core_mask = str(query.get("result_core_mask_hex"))
    result_core_width = require_int(query.get("result_core_width"), "result width")
    status = require_int(query.get("status"), "query status")
    if mask_width(result_core_mask) != result_core_width:
        raise RuntimeError("native result mask width differs")
    direct_clause_sha256 = (
        mask_to_clause_sha256(result_core_mask, CANDIDATE_HEX)
        if status == 20
        else None
    )
    exact_status20_core = (
        status == 20
        and mask_is_subset(result_core_mask, INITIAL_MASK_HEX)
        and result_core_width <= 244
    )
    same_m244 = (
        exact_status20_core
        and result_core_mask == INITIAL_MASK_HEX
        and result_core_width == 244
        and direct_clause_sha256 == EXPECTED_QUERY_CLAUSE_SHA256
    )
    strict_subset = exact_status20_core and result_core_width < 244
    semantic_argv = [*command[:-1], "<BOUNDARY_CONTROL_FD>"]
    result = {
        "schema": "o1c0148-recursive-m244-q0-boundary-execution-result-v1",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "attempt_id": "O1C-0148",
        "status": status,
        "exact_status20_core": exact_status20_core,
        "same_m244_confirmed": same_m244,
        "strict_subset_promotable": strict_subset,
        "query": query,
        "execution": {
            "native_pid": process.pid if process is not None else None,
            "native_return_code": return_code,
            "query_count_executed": 1,
            "query_one_started": False,
            "termination_point": "native emit safe-boundary after query zero",
            "wall_seconds_including_native_load": time.perf_counter() - started,
            "semantic_argv": semantic_argv,
            "semantic_argv_sha256": sha256_bytes(canonical(semantic_argv)),
        },
        "selection": {
            "source_attempt_id": "O1C-0147",
            "action_id": "RECURSIVE_DISTILL_M244",
            "launch_spec_sha256": LAUNCH_SPEC_SHA256,
        },
        "artifacts": {
            "native_sha256": NATIVE_SHA256,
            "cnf_sha256": CNF_SHA256,
            "preflight_sha256": PREFLIGHT_SHA256,
            "executor_sha256": sha256_path(Path(__file__)),
            "transcript_sha256": sha256_bytes(transcript),
            "transcript_bytes": len(transcript),
            "stderr_sha256": sha256_bytes(stderr_raw),
            "direct_clause_sha256": direct_clause_sha256,
        },
        "claim_boundary": {
            "target_or_reveal_consumed": False,
            "key_recovery_claimed": status == 10,
            "new_exact_gain_claimed": False,
            "same_m244_confirmed": same_m244,
            "strict_subset_promotable": strict_subset,
        },
    }
    result_payload = canonical(result) + b"\n"
    atomic_create(RESULT, result_payload)
    sys.stdout.buffer.write(result_payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

