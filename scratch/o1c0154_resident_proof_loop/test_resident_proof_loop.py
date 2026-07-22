#!/usr/bin/env python3
"""Toy multi-boundary and selector-ACK tests for O1C-0154."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import IO, Mapping

import resident_proof_loop_preflight as preflight
import run_o1c0155_resident_loop as controller


def row(stream: IO[bytes], label: str) -> Mapping[str, object]:
    _raw, value = controller.read_row(stream, label)
    return value


def query(
    ordinal: int,
    status: int,
    query_mask: str,
    result_mask: str,
    attempted: str,
    active_width: int,
    accepted: bool,
) -> dict[str, object]:
    return {
        "schema": controller.QUERY_SCHEMA,
        "query_ordinal": ordinal,
        "phase": "core_feed" if ordinal == 0 else "chunk_deletion",
        "block_size": None if ordinal == 0 else 128,
        "attempted_drop_mask_hex": attempted,
        "query_mask_hex": query_mask,
        "query_width": sum(byte.bit_count() for byte in bytes.fromhex(query_mask)),
        "status": status,
        "result_core_mask_hex": result_mask,
        "result_core_width": sum(byte.bit_count() for byte in bytes.fromhex(result_mask)),
        "active_width_after": active_width,
        "accepted": accepted,
        "delta_conflicts": 0 if status == 20 else 4096,
        "delta_decisions": 0,
        "delta_propagations": 1,
        "wall_microseconds": 1,
        "key_model_hex": None,
        "scheduler_generation": 1 + ordinal,
        "scheduler_local_epoch": ordinal,
        "scheduler_order_sha256": "1" * 64,
        "scheduler_reload_status": "updated",
    }


def toy_protocol() -> dict[str, object]:
    order_sha = "1" * 64
    header = {
        "schema": controller.HEADER_SCHEMA,
        "candidate_hex": preflight.CANDIDATE_HEX,
        "initial_mask_hex": preflight.M244_MASK_HEX,
        "initial_width": 244,
        "query_limit": 512,
        "conflict_limit_per_query": 4096,
        "feed_order_sha256": preflight.FEED_ORDER_SHA256,
        "initial_scheduler_generation": 1,
        "initial_scheduler_order_sha256": order_sha,
        "state_lifecycle": "single-process-persistent-core-and-learned-clauses",
        "scientific_timeout": None,
    }
    q0 = query(
        0,
        20,
        preflight.M244_MASK_HEX,
        preflight.M244_MASK_HEX,
        controller.ZERO_MASK_HEX,
        244,
        False,
    )
    q1 = query(
        1,
        0,
        preflight.Q1_QUERY_MASK_HEX,
        controller.ZERO_MASK_HEX,
        preflight.Q1_DROP_MASK_HEX,
        244,
        False,
    )
    q2 = query(
        2,
        20,
        preflight.Q1_DROP_MASK_HEX,
        preflight.Q1_DROP_MASK_HEX,
        preflight.Q1_QUERY_MASK_HEX,
        128,
        True,
    )
    script = (
        "import json,os,sys\n"
        "fd=int(sys.argv[1])\n"
        f"rows={json.dumps([header, q0, q1, q2], separators=(',', ':'))!r}\n"
        "rows=json.loads(rows)\n"
        "print(json.dumps(rows[0],separators=(',',':')),flush=True)\n"
        "print(json.dumps(rows[1],separators=(',',':')),flush=True)\n"
        "assert os.read(fd,1)==b'c'\n"
        "print(json.dumps(rows[2],separators=(',',':')),flush=True)\n"
        "assert os.read(fd,1)==b'c'\n"
        "print(json.dumps(rows[3],separators=(',',':')),flush=True)\n"
    )
    read_fd, write_fd = os.pipe()
    process = subprocess.Popen(
        [sys.executable, "-c", script, str(read_fd)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        pass_fds=(read_fd,),
    )
    os.close(read_fd)
    try:
        assert process.stdout is not None and process.stderr is not None
        observed_header = row(process.stdout, "toy header")
        controller.validate_header(observed_header, 1, order_sha)
        observed_q0 = row(process.stdout, "toy q0")
        assert controller.validate_query(observed_q0, 0) == 20
        assert os.write(write_fd, b"c") == 1
        observed_q1 = row(process.stdout, "toy q1")
        assert controller.validate_query(observed_q1, 1) == 0
        assert os.write(write_fd, b"c") == 1
        observed_q2 = row(process.stdout, "toy q2")
        assert controller.validate_query(observed_q2, 2) == 20
        assert process.wait(timeout=10) == 0
        assert process.stderr.read() == b""
    finally:
        os.close(write_fd)
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
    return {"same_pid": process.pid, "queries": 3, "boundary_commands": 2}


def selector_ack() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="o1c0154-ack-") as temporary:
        root = Path(temporary)
        order = "".join(f"{variable}\n" for variable in range(1, 257)).encode("ascii")
        order_sha = hashlib.sha256(order).hexdigest()
        current = {
            "schema": controller.ORDER_SCHEMA,
            "generation": 2,
            "order_sha256": order_sha,
        }
        checkpoint = {
            "generation": 2,
            "sources": {controller.SOURCE_KEY: {"offset": 123}},
        }
        original = (
            controller.SHARED_ORDER,
            controller.SHARED_CURRENT,
            controller.SHARED_CHECKPOINT,
            controller.ACTIVE_ORDER,
            controller.ACTIVE_METADATA,
        )
        try:
            controller.SHARED_ORDER = root / "shared-order.txt"
            controller.SHARED_CURRENT = root / "shared-current.json"
            controller.SHARED_CHECKPOINT = root / "checkpoint.json"
            controller.ACTIVE_ORDER = root / "active-order.txt"
            controller.ACTIVE_METADATA = root / "active-current.json"
            controller.SHARED_ORDER.write_bytes(order)
            controller.SHARED_CURRENT.write_bytes(controller.canonical(current) + b"\n")
            controller.SHARED_CHECKPOINT.write_bytes(
                controller.canonical(checkpoint) + b"\n"
            )
            generation, observed_sha = controller.wait_for_receipt_ack(123, 1)
            assert generation == 2 and observed_sha == order_sha
            assert controller.ACTIVE_ORDER.read_bytes() == order
        finally:
            (
                controller.SHARED_ORDER,
                controller.SHARED_CURRENT,
                controller.SHARED_CHECKPOINT,
                controller.ACTIVE_ORDER,
                controller.ACTIVE_METADATA,
            ) = original
    return {"generation": 2, "offset": 123, "order_sha256": order_sha}


def main() -> int:
    protocol = toy_protocol()
    ack = selector_ack()
    payload = preflight.build_payload()
    state = controller.object_(payload.get("bounded_state"), "bounded state")
    hierarchy = controller.object_(payload.get("hierarchy"), "hierarchy")
    q2 = controller.object_(hierarchy.get("q2_conditional_on_q1_status0"), "q2")
    launch = controller.object_(payload.get("launch_spec"), "launch")
    if (
        state.get("serialized_bytes") != 10_296
        or state.get("update_count") != 12
        or q2.get("query_width") != 128
        or q2.get("attempted_drop_width") != 116
        or launch.get("successor_attempt_id") != "O1C-0155"
    ):
        raise AssertionError("resident preflight invariant differs")
    print(
        json.dumps(
            {
                "schema": "o1c0154-resident-proof-loop-test-v1",
                "passed": True,
                "checks": 18,
                "scientific_solver_calls": 0,
                "toy_protocol_processes": 1,
                "protocol": protocol,
                "selector_ack": ack,
                "state_bytes": 10_296,
                "state_update": 12,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
