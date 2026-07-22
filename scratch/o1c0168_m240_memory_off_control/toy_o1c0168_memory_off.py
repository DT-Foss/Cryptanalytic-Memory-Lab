#!/usr/bin/env python3
"""Protocol-only toy for O1C-0168; it never reads a CNF."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Mapping, Sequence


HEADER_SCHEMA = "o1c0156-explicit-mask-resident-header-v1"
COMMAND_SCHEMA = "o1c0156-explicit-mask-resident-command-v1"
RECEIPT_SCHEMA = "o1c0156-explicit-mask-resident-receipt-v1"
FOOTER_SCHEMA = "o1c0156-explicit-mask-resident-footer-v1"
ZERO_MASK_HEX = "00" * 32

CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
PARENT_M242_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffffff77f"
)
PARENT_M242_CLAUSE_SHA256 = (
    "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f"
)
M240_MASK_HEX = "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
FROZEN_SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
INITIAL_SELECTOR_GENERATION = 1698


def emit(value: Mapping[str, object]) -> None:
    sys.stdout.write(json.dumps(value, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def integer(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("expected integer")
    return value


def string(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("expected string")
    return value


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=("match", "mismatch", "malformed"),
    )
    return parser.parse_args(argv)


def footer(native_pid: int, receipt: Mapping[str, object]) -> Mapping[str, object]:
    return {
        "schema": FOOTER_SCHEMA,
        "native_pid": native_pid,
        "append_only": True,
        "explicit_terminal": True,
        "terminal_reason": "controller_stop",
        "terminal_detail": "single_cold_control_stop",
        "initial_width": 242,
        "final_active_mask_hex": string(receipt["active_mask_after_hex"]),
        "final_width": integer(receipt["active_width_after"]),
        "query_count": 1,
        "next_sequence": 2,
        "active_generation": integer(receipt["active_generation_after"]),
        "sat_count": 0,
        "unsat_count": 0,
        "unknown_count": 1,
        "adopted_core_count": 0,
        "total_conflicts": integer(receipt["cumulative_conflicts"]),
        "total_decisions": integer(receipt["cumulative_decisions"]),
        "total_propagations": integer(receipt["cumulative_propagations"]),
        "injected_clause_sha256": PARENT_M242_CLAUSE_SHA256,
    }


def main(argv: Sequence[str] | None = None) -> int:
    mode = parse_args(argv).mode
    native_pid = os.getpid()
    emit(
        {
            "schema": HEADER_SCHEMA,
            "cadical_version": "3.0.0",
            "native_pid": native_pid,
            "variables": 259616,
            "key_variables": 256,
            "conflict_limit_per_query": 4096,
            "query_limit": 512,
            "seed": 0,
            "candidate_hex": CANDIDATE_HEX,
            "initial_mask_hex": PARENT_M242_MASK_HEX,
            "initial_width": 242,
            "active_generation": 0,
            "feed_order_sha256": FEED_ORDER_SHA256,
            "initial_selector_generation": INITIAL_SELECTOR_GENERATION,
            "initial_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "injected_clause_sha256": PARENT_M242_CLAUSE_SHA256,
            "command_schema": COMMAND_SCHEMA,
            "receipt_schema": RECEIPT_SCHEMA,
            "target_or_reveal_consumed": False,
            "scientific_timeout": None,
        }
    )
    query = json.loads(sys.stdin.readline())
    if mode == "malformed":
        sys.stdout.write('{"schema":"paid-but-malformed"}\n')
        sys.stdout.flush()
        return 0
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "native_pid": native_pid,
        "command_sequence": integer(query["sequence"]),
        "command_id": string(query["command_id"]),
        "previous_receipt_sequence": query["previous_receipt_sequence"],
        "policy_label": string(query["policy_label"]),
        "context_label": string(query["context_label"]),
        "phase": string(query["phase"]),
        "attempted_count": integer(query["attempted_count"]),
        "mask_attempt_ordinal": integer(query["mask_attempt_ordinal"]),
        "retry_of_sequence": query["retry_of_sequence"],
        "parent_id": query["parent_id"],
        "child_index": query["child_index"],
        "depth": integer(query["depth"]),
        "expected_selector_generation": integer(query["expected_selector_generation"]),
        "expected_selector_order_sha256": string(query["expected_selector_order_sha256"]),
        "observed_selector_generation": integer(query["expected_selector_generation"]),
        "observed_selector_order_sha256": string(query["expected_selector_order_sha256"]),
        "selector_reload_status": "unchanged",
        "active_generation_before": 0,
        "active_generation_after": 0,
        "active_mask_before_hex": PARENT_M242_MASK_HEX,
        "attempted_drop_mask_hex": string(query["attempted_drop_mask_hex"]),
        "query_mask_hex": M240_MASK_HEX,
        "query_width": 240,
        "status": 0,
        "result_core_mask_hex": ZERO_MASK_HEX,
        "result_core_width": 0,
        "active_mask_after_hex": PARENT_M242_MASK_HEX,
        "active_width_after": 242,
        "adopted_core": False,
        "delta_conflicts": 4097,
        "delta_decisions": 16104,
        "delta_propagations": 230175886,
        "cumulative_conflicts": 4097,
        "cumulative_decisions": 16104,
        "cumulative_propagations": 230175886,
        "wall_microseconds": 123456,
        "key_model_hex": None,
        "public_verification_required": False,
    }
    if mode == "mismatch":
        receipt["delta_decisions"] = 16105
        receipt["cumulative_decisions"] = 16105
    emit(receipt)
    stop = json.loads(sys.stdin.readline())
    if stop.get("command") != "stop":
        return 4
    emit(footer(native_pid, receipt))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
