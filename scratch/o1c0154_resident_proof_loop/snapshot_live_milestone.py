#!/usr/bin/env python3
"""Seal a boundary-consistent prefix of the still-running O1C-0155 lineage."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Mapping


ROOT = Path(__file__).resolve().parents[2]
RESEARCH = ROOT / "research"
LIVE = RESEARCH / "O1C0155_RESIDENT_PROOF_LOOP_20260722_LIVE.jsonl"
CHECKPOINT = RESEARCH / "O1C0155_RESIDENT_PROOF_LOOP_CHECKPOINT_20260722.json"
PID_RECORD = RESEARCH / "O1C0155_RESIDENT_PROOF_LOOP_PID_20260722.json"
PREFLIGHT = RESEARCH / "O1C0154_RESIDENT_PROOF_LOOP_PREFLIGHT_20260722.json"
CONTROLLER = (
    ROOT / "scratch/o1c0154_resident_proof_loop/run_o1c0155_resident_loop.py"
)


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def sha(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sha_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def obj(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise RuntimeError(f"{label} is not an object")
    return value


def integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeError(f"{label} is not an integer")
    return value


def main() -> int:
    checkpoint = obj(json.loads(CHECKPOINT.read_bytes()), "checkpoint")
    process = obj(json.loads(PID_RECORD.read_bytes()), "PID record")
    if checkpoint.get("status") not in {"boundary", "continued"}:
        raise RuntimeError("controller is not at a retained live boundary")
    ordinal = integer(checkpoint.get("query_ordinal"), "query ordinal")
    offset = integer(checkpoint.get("transcript_offset"), "transcript offset")
    prefix = LIVE.read_bytes()[:offset]
    if len(prefix) != offset or not prefix.endswith(b"\n"):
        raise RuntimeError("live prefix boundary differs")
    rows = [obj(json.loads(raw), "live row") for raw in prefix.splitlines()]
    queries = [row for row in rows if row.get("schema") == "o1-256-cadical-core-shrinker-query-v1"]
    if len(queries) != ordinal + 1 or queries[-1].get("query_ordinal") != ordinal:
        raise RuntimeError("checkpoint and live prefix differ")
    native_pid = integer(checkpoint.get("native_pid"), "native PID")
    if process.get("pid") != native_pid:
        raise RuntimeError("PID record differs")
    os.kill(native_pid, 0)
    generations = [integer(row.get("scheduler_generation"), "generation") for row in queries]
    if any(right <= left for left, right in zip(generations, generations[1:])):
        raise RuntimeError("scheduler generations are not strictly increasing")
    deletion_masks = [
        str(row.get("attempted_drop_mask_hex")) for row in queries if row.get("query_ordinal") != 0
    ]
    if len(set(deletion_masks)) != len(deletion_masks):
        raise RuntimeError("resident loop repeated a deletion mask")
    status_counts = {
        str(status): sum(row.get("status") == status for row in queries)
        for status in (0, 10, 20)
    }
    block_counts: dict[str, int] = {}
    for row in queries[1:]:
        key = str(row.get("block_size"))
        block_counts[key] = block_counts.get(key, 0) + 1
    result = {
        "schema": "o1c0155-resident-proof-loop-live-milestone-v1",
        "attempt_id": "O1C-0155",
        "recorded_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "milestone_query_ordinal": ordinal,
        "status": "LIVE_CONTINUAL_PROOF_LOOP",
        "native_pid": native_pid,
        "native_pid_alive_at_snapshot": True,
        "queries_completed": len(queries),
        "boundary_commands_written": checkpoint.get("boundary_commands_written"),
        "selector_generation_first": generations[0],
        "selector_generation_last_query": generations[-1],
        "selector_ack_generation": checkpoint.get("selector_generation"),
        "scheduler_generations_strictly_increasing": True,
        "unique_deletion_masks": len(deletion_masks),
        "repeated_deletion_masks": 0,
        "status_counts": status_counts,
        "block_size_counts": block_counts,
        "last_query": queries[-1],
        "aggregate": {
            "conflicts": sum(integer(row.get("delta_conflicts"), "conflicts") for row in queries),
            "decisions": sum(integer(row.get("delta_decisions"), "decisions") for row in queries),
            "propagations": sum(integer(row.get("delta_propagations"), "propagations") for row in queries),
            "query_wall_microseconds": sum(integer(row.get("wall_microseconds"), "wall") for row in queries),
            "peak_rss_bytes": max(integer(row.get("peak_rss_bytes"), "RSS") for row in queries),
        },
        "artifacts": {
            "live_prefix_bytes": offset,
            "live_prefix_sha256": sha(prefix),
            "preflight_sha256": sha_path(PREFLIGHT),
            "controller_sha256": sha_path(CONTROLLER),
            "snapshot_source_sha256": sha_path(Path(__file__)),
        },
        "claim_boundary": {
            "native_process_signals_sent": 0,
            "target_or_reveal_consumed": False,
            "new_exact_gain_claimed": False,
            "recovered_bits": 0,
            "recovered_keys": 0,
            "run_is_terminal": False,
        },
    }
    path = RESEARCH / f"O1C0155_RESIDENT_PROOF_LOOP_MILESTONE_Q{ordinal:03d}_20260722.json"
    payload = canonical(result) + b"\n"
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o444,
    )
    try:
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise RuntimeError("short write while sealing live milestone")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    print(json.dumps({"path": str(path.relative_to(ROOT)), "sha256": sha(payload), **result["aggregate"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
