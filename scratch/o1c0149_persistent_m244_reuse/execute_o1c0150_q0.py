#!/usr/bin/env python3
"""Execute exactly one sealed O1C-0150 injected-M244 boundary query."""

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
PREFLIGHT = ROOT / "research/O1C0149_PERSISTENT_M244_REUSE_PREFLIGHT_20260722.json"
BINARY = HERE / "persistent-m244-clause-reuse"
TRANSCRIPT = ROOT / "research/O1C0150_PERSISTENT_M244_REUSE_Q0_20260722_LIVE.jsonl"
STDERR = ROOT / "research/O1C0150_PERSISTENT_M244_REUSE_Q0_STDERR_20260722.log"
RESULT = ROOT / "research/O1C0150_PERSISTENT_M244_REUSE_Q0_RESULT_20260722.json"

BINARY_SHA256 = "47ad805471f8d6fe5d69675094fb1278ee19a50096ef9978bbf20a3d6108b97c"
CNF_SHA256 = "7ee6989927b425806658200cb615b590e70e71eaa9e89181b9de1c1bb63730cd"
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
M244_MASK_HEX = "00fffffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
M244_SHA256 = "e2470369e36237350babe5031f4a8e7d539c3c2c8e37964c73710453f9bad047"
HEADER_SCHEMA = "o1-256-cadical-live-adaptive-core-shrinker-header-v1"
QUERY_SCHEMA = "o1-256-cadical-core-shrinker-query-v1"
MAXIMUM_LINE_BYTES = 1 << 20
BASELINE = {
    "conflicts": 4099,
    "decisions": 12470,
    "propagations": 311137379,
    "wall_microseconds": 115967392,
}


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


def clause_sha256(mask_hex: str, candidate_hex: str) -> str:
    mask = bytes.fromhex(mask_hex)
    candidate = bytes.fromhex(candidate_hex)
    literals = []
    for bit in range(256):
        if (mask[bit // 8] >> (bit % 8)) & 1:
            value = (candidate[bit // 8] >> (bit % 8)) & 1
            literals.append(-(bit + 1) if value else bit + 1)
    return sha256_bytes(canonical(literals))


def integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeError(f"{label} is not an integer")
    return value


def load_launch() -> tuple[Mapping[str, object], list[str]]:
    envelope = object_(json.loads(PREFLIGHT.read_bytes()), "preflight")
    payload = object_(envelope.get("scientific_payload"), "scientific payload")
    if (
        envelope.get("attempt_id") != "O1C-0149"
        or envelope.get("decision") != "GO"
        or sha256_bytes(canonical(payload)) != envelope.get("scientific_payload_sha256")
    ):
        raise RuntimeError("preflight envelope differs")
    action = object_(payload.get("next_action"), "next action")
    launch = object_(action.get("launch_spec"), "launch spec")
    if (
        action.get("action_id") != "PERSISTENT_REUSE_INJECT_M244"
        or launch.get("successor_attempt_id") != "O1C-0150"
    ):
        raise RuntimeError("selected launch differs")
    raw_argv = launch.get("semantic_argv")
    if not isinstance(raw_argv, list) or any(not isinstance(item, str) for item in raw_argv):
        raise RuntimeError("semantic argv differs")
    return envelope, list(raw_argv)


def main() -> int:
    if any(path.exists() for path in (TRANSCRIPT, STDERR, RESULT)):
        raise RuntimeError("O1C-0150 output already exists")
    if sha256_path(BINARY) != BINARY_SHA256:
        raise RuntimeError("injection binary seal differs")
    envelope, semantic_argv = load_launch()
    if semantic_argv[0] != str(BINARY.relative_to(ROOT)):
        raise RuntimeError("launch binary path differs")

    control_read, control_write = os.pipe()
    process: subprocess.Popen[bytes] | None = None
    header_raw = b""
    query_raw = b""
    stderr_raw = b""
    return_code: int | None = None
    started = time.perf_counter()
    try:
        command = [
            str(ROOT / item) if index in (0, 2, 10, 12, 14) else item
            for index, item in enumerate(semantic_argv)
        ]
        boundary_index = command.index("<BOUNDARY_CONTROL_FD>")
        command[boundary_index] = str(control_read)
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
        query_raw, query = read_object(process.stdout, "native q0")
        if (
            header.get("schema") != HEADER_SCHEMA
            or header.get("candidate_hex") != CANDIDATE_HEX
            or header.get("initial_mask_hex") != M244_MASK_HEX
            or header.get("initial_width") != 244
            or header.get("query_limit") != 512
            or header.get("conflict_limit_per_query") != 4096
            or query.get("schema") != QUERY_SCHEMA
            or query.get("query_ordinal") != 0
            or query.get("phase") != "core_feed"
            or query.get("query_mask_hex") != M244_MASK_HEX
            or query.get("query_width") != 244
        ):
            raise RuntimeError("native injected-q0 contract differs")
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

    transcript = header_raw + query_raw
    atomic_create(TRANSCRIPT, transcript)
    atomic_create(STDERR, stderr_raw)
    status = integer(query.get("status"), "status")
    result_mask = str(query.get("result_core_mask_hex"))
    result_width = integer(query.get("result_core_width"), "result width")
    direct_sha = clause_sha256(result_mask, CANDIDATE_HEX) if status == 20 else None
    same_m244 = status == 20 and result_mask == M244_MASK_HEX and result_width == 244
    strict_subset = status == 20 and 0 < result_width < 244
    metrics = {
        "conflicts": integer(query.get("delta_conflicts"), "conflicts"),
        "decisions": integer(query.get("delta_decisions"), "decisions"),
        "propagations": integer(query.get("delta_propagations"), "propagations"),
        "wall_microseconds": integer(
            query.get("wall_microseconds"), "wall microseconds"
        ),
    }
    comparison = {
        name: {
            "baseline": BASELINE[name],
            "injected": value,
            "ratio_injected_over_baseline": value / BASELINE[name],
            "absolute_reduction": BASELINE[name] - value,
        }
        for name, value in metrics.items()
    }
    result = {
        "schema": "o1c0150-persistent-m244-reuse-q0-result-v1",
        "attempt_id": "O1C-0150",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "status": status,
        "same_m244_confirmed": same_m244,
        "strict_subset_promotable": strict_subset,
        "query": query,
        "proof_work_comparison_vs_o1c0148": comparison,
        "execution": {
            "native_pid": process.pid if process is not None else None,
            "native_return_code": return_code,
            "query_count_executed": 1,
            "query_one_started": False,
            "termination_point": "native emit safe-boundary after injected query zero",
            "wall_seconds_including_load": time.perf_counter() - started,
            "semantic_argv": semantic_argv,
        },
        "artifacts": {
            "binary_sha256": BINARY_SHA256,
            "cnf_sha256": CNF_SHA256,
            "preflight_sha256": sha256_path(PREFLIGHT),
            "executor_sha256": sha256_path(Path(__file__)),
            "transcript_sha256": sha256_bytes(transcript),
            "stderr_sha256": sha256_bytes(stderr_raw),
            "result_direct_clause_sha256": direct_sha,
            "injected_clause_sha256": M244_SHA256,
        },
        "claim_boundary": {
            "target_or_reveal_consumed": False,
            "new_exact_gain_claimed": False,
            "proof_work_reduction_measured": True,
            "strict_subset_requires_exact_union_enumeration": strict_subset,
            "sat_requires_public_verification": status == 10,
        },
    }
    payload = canonical(result) + b"\n"
    atomic_create(RESULT, payload)
    sys.stdout.buffer.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
