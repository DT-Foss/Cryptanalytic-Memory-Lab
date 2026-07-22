#!/usr/bin/env python3
"""Toy native-injection proof plus no-scientific-solver preflight checks."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import IO, Mapping

import persistent_m244_reuse_preflight as target


def object_(value: object, label: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise AssertionError(f"{label} differs")
    return value


def read_json_line(stream: IO[bytes], label: str) -> Mapping[str, object]:
    raw = stream.readline(1 << 20)
    if not raw.endswith(b"\n"):
        raise AssertionError(f"{label} is incomplete")
    return object_(json.loads(raw), label)


def toy_injection_test() -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix="o1c0149-toy-") as temporary:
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
        mask = "01" + "00" * 31
        clause_sha = hashlib.sha256(b"[1]").hexdigest()
        read_fd, write_fd = os.pipe()
        process: subprocess.Popen[bytes] | None = None
        try:
            process = subprocess.Popen(
                [
                    str(target.EXTENSION_BINARY),
                    "--cnf",
                    str(cnf),
                    "--candidate-hex",
                    "00" * 32,
                    "--initial-mask-hex",
                    mask,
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
            query = read_json_line(process.stdout, "toy q0")
            if (
                header.get("initial_width") != 1
                or query.get("status") != 20
                or query.get("query_width") != 1
                or query.get("result_core_width") != 1
                or query.get("result_core_mask_hex") != mask
            ):
                raise AssertionError("toy injected exact-core result differs")
            process.terminate()
            if process.wait(timeout=10) != -15 or process.stderr.read():
                raise AssertionError("toy safe-boundary termination differs")
            return {
                "status": query["status"],
                "query_width": query["query_width"],
                "result_core_width": query["result_core_width"],
                "injected_clause_sha256": clause_sha,
            }
        finally:
            if read_fd >= 0:
                os.close(read_fd)
            os.close(write_fd)
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


def main() -> int:
    toy = toy_injection_test()
    payload = target.build_scientific_payload()
    state = object_(payload.get("bounded_state"), "state")
    attic = object_(payload.get("causal_attic"), "attic")
    current = object_(attic.get("current_coverage"), "coverage")
    action = object_(payload.get("next_action"), "action")
    launch = object_(action.get("launch_spec"), "launch")
    argv = launch.get("semantic_argv")
    if not isinstance(argv, list):
        raise AssertionError("launch argv differs")
    if (
        state.get("serialized_bytes") != 10_296
        or state.get("update_count") != 10
        or current.get("existing_union_keys") != 5120
        or current.get("existing_union_ordinals_sha256")
        != target.CURRENT_UNION_FINGERPRINT
        or action.get("action_id") != "PERSISTENT_REUSE_INJECT_M244"
        or launch.get("successor_attempt_id") != "O1C-0150"
        or argv[argv.index("--inject-proven-clause-sha256") + 1]
        != target.M244_SHA256
        or argv[argv.index("--query-limit") + 1] != "512"
        or argv[argv.index("--boundary-control-fd") + 1]
        != "<BOUNDARY_CONTROL_FD>"
    ):
        raise AssertionError("persistent-reuse preflight invariant differs")
    print(
        json.dumps(
            {
                "schema": "o1c0149-persistent-m244-reuse-test-v1",
                "passed": True,
                "checks": 11,
                "toy_solver_calls": 1,
                "scientific_solver_calls": 0,
                "toy": toy,
                "state_update": state["update_count"],
                "state_bytes": state["serialized_bytes"],
                "exact_union": current["existing_union_keys"],
                "selected_action": action["action_id"],
            },
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
