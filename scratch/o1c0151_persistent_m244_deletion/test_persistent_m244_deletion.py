#!/usr/bin/env python3
"""Toy two-boundary proof plus no-scientific-call O1C-0151 checks."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import IO, Mapping

import persistent_m244_deletion_preflight as target


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise AssertionError(f"{label} differs")
    return value


def read_json_line(stream: IO[bytes], label: str) -> Mapping[str, object]:
    raw = stream.readline(1 << 20)
    if not raw.endswith(b"\n"):
        raise AssertionError(f"{label} is incomplete")
    return object_(json.loads(raw), label)


def toy_two_boundary_test() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="o1c0151-toy-") as temporary:
        root = Path(temporary)
        cnf = root / "toy.cnf"
        feed = root / "feed.txt"
        live = root / "live.txt"
        metadata = root / "metadata.json"
        cnf.write_text("p cnf 256 0\n", encoding="ascii")
        order = "".join(f"{variable}\n" for variable in range(1, 257))
        feed.write_text(order, encoding="ascii")
        live.write_text(order, encoding="ascii")
        order_sha = hashlib.sha256(order.encode("ascii")).hexdigest()
        metadata.write_text(
            json.dumps(
                {
                    "schema": "o1-256-living-core-selector-order-v1",
                    "generation": 1,
                    "order_sha256": order_sha,
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n",
            encoding="ascii",
        )
        initial_mask = "ff" * 25 + "00" * 7
        expected_drop = "ff" * 16 + "00" * 16
        expected_query = "00" * 16 + "ff" * 9 + "00" * 7
        clause_sha = hashlib.sha256(
            json.dumps(list(range(1, 201)), separators=(",", ":")).encode("ascii")
        ).hexdigest()
        read_fd, write_fd = os.pipe()
        process: subprocess.Popen[bytes] | None = None
        try:
            process = subprocess.Popen(
                [
                    str(target.REUSED_BINARY),
                    "--cnf",
                    str(cnf),
                    "--candidate-hex",
                    "00" * 32,
                    "--initial-mask-hex",
                    initial_mask,
                    "--inject-proven-clause-sha256",
                    clause_sha,
                    "--feed-order",
                    str(feed),
                    "--live-order",
                    str(live),
                    "--order-metadata",
                    str(metadata),
                    "--conflict-limit",
                    "4096",
                    "--query-limit",
                    "512",
                    "--seed",
                    "0",
                    "--boundary-control-fd",
                    str(read_fd),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=(read_fd,),
                start_new_session=True,
            )
            os.close(read_fd)
            read_fd = -1
            if process.stdout is None or process.stderr is None:
                raise AssertionError("toy pipes differ")
            header = read_json_line(process.stdout, "toy header")
            q0 = read_json_line(process.stdout, "toy q0")
            if (
                header.get("initial_width") != 200
                or q0.get("query_ordinal") != 0
                or q0.get("phase") != "core_feed"
                or q0.get("status") != 20
                or q0.get("query_width") != 200
                or q0.get("result_core_width") != 200
                or q0.get("result_core_mask_hex") != initial_mask
                or q0.get("accepted") is not False
            ):
                raise AssertionError("toy injected q0 result differs")
            if os.write(write_fd, b"c") != 1:
                raise AssertionError("toy boundary continuation differs")
            q1 = read_json_line(process.stdout, "toy q1")
            if (
                q1.get("query_ordinal") != 1
                or q1.get("phase") != "chunk_deletion"
                or q1.get("block_size") != 128
                or q1.get("attempted_drop_mask_hex") != expected_drop
                or q1.get("query_mask_hex") != expected_query
                or q1.get("query_width") != 72
                or q1.get("status") != 10
                or q1.get("accepted") is not False
                or q1.get("active_width_after") != 200
                or not isinstance(q1.get("key_model_hex"), str)
            ):
                raise AssertionError("toy first narrower q1 result differs")
            process.terminate()
            if process.wait(timeout=10) != -15 or process.stderr.read():
                raise AssertionError("toy q1 safe-boundary termination differs")
            return {
                "q0_status": q0["status"],
                "q0_width": q0["query_width"],
                "boundary_commands": 1,
                "q1_status": q1["status"],
                "q1_block_size": q1["block_size"],
                "q1_query_width": q1["query_width"],
                "q1_attempted_drop_width": 128,
            }
        finally:
            if read_fd >= 0:
                os.close(read_fd)
            os.close(write_fd)
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def main() -> int:
    toy = toy_two_boundary_test()
    payload = target.build_scientific_payload()
    state = object_(payload.get("bounded_state"), "state")
    attic = object_(payload.get("causal_attic"), "attic")
    current = object_(attic.get("current_coverage"), "coverage")
    action = object_(payload.get("next_action"), "action")
    launch = object_(action.get("launch_spec"), "launch")
    q1 = object_(action.get("q1_semantics"), "q1 semantics")
    projection = object_(
        action.get("conditional_status20_projection"), "conditional projection"
    )
    old_m244 = target.exact_gain_against_attic(target.M244_MASK_HEX)
    projected_gain = projection.get("marginal_new_keys")
    if (
        state.get("serialized_bytes") != 10_296
        or state.get("update_count") != 11
        or current.get("existing_union_keys") != 5120
        or current.get("existing_union_ordinals_sha256")
        != target.CURRENT_UNION_FINGERPRINT
        or action.get("action_id") != "PERSISTENT_M244_FIRST_128_DELETION"
        or q1.get("attempted_drop_mask_hex") != target.Q1_DROP_MASK_HEX
        or q1.get("attempted_drop_width") != 128
        or q1.get("query_mask_hex") != target.Q1_QUERY_MASK_HEX
        or q1.get("query_width") != 116
        or q1.get("selector_generation") != target.FROZEN_GENERATION
        or q1.get("selector_order_sha256") != target.FROZEN_ORDER_SHA256
        or launch.get("successor_attempt_id") != "O1C-0152"
        or projection.get("projected_clause_keys") != 1 << 140
        or isinstance(projected_gain, bool)
        or not isinstance(projected_gain, int)
        or projected_gain <= 0
        or old_m244.get("projected_clause_keys") != 4096
        or old_m244.get("intersection_keys") != 4096
        or old_m244.get("marginal_new_keys") != 0
    ):
        raise AssertionError("persistent-deletion preflight invariant differs")
    print(
        json.dumps(
            {
                "schema": "o1c0151-persistent-m244-deletion-test-v1",
                "passed": True,
                "checks": 23,
                "toy_solver_calls": 1,
                "scientific_solver_calls": 0,
                "toy": toy,
                "state_update": state["update_count"],
                "state_bytes": state["serialized_bytes"],
                "exact_union": current["existing_union_keys"],
                "selected_action": action["action_id"],
                "q1_query_width": q1["query_width"],
                "conditional_q1_gain_keys": projection["marginal_new_keys"],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
