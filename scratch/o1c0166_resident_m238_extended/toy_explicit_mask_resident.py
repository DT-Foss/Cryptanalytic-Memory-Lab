#!/usr/bin/env python3
"""Protocol-only one-PID M240-to-alternative-M238 toy; it never reads a CNF."""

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
CANDIDATE_HEX = "3f28ee424bf1c1b82f71187b482b06937381897e553919b0a3600d746880e592"
PARENT_M240_MASK_HEX = (
    "00fcfffffdffffffffffffffffdffffffffffffffffffffffffffffffeffd77f"
)
PARENT_M240_CLAUSE_SHA256 = (
    "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558"
)
FROZEN_SELECTOR_ORDER_SHA256 = (
    "878a978f0c8912f53aa5bd87a1558dbfb012f9994311a9e692051f7b4de4b751"
)
FEED_ORDER_SHA256 = "f6953e92646551e7cd33d002e212da3f41b14d4e271b162921a1234ce417d15e"
INITIAL_SELECTOR_GENERATION = 1698
ZERO_MASK_HEX = "00" * 32


def emit(value: Mapping[str, object]) -> None:
    sys.stdout.write(json.dumps(value, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def width(mask_hex: str) -> int:
    return sum(byte.bit_count() for byte in bytes.fromhex(mask_hex))


def difference(left_hex: str, right_hex: str) -> str:
    return bytes(
        left & ~right
        for left, right in zip(
            bytes.fromhex(left_hex), bytes.fromhex(right_hex), strict=True
        )
    ).hex()


def parse_statuses(value: str) -> list[int]:
    if value == "bad":
        return [-1]
    if value == "crash":
        return [-2]
    try:
        statuses = [int(item) for item in value.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "statuses must be 0, 10, 20, bad, or crash"
        ) from exc
    if not statuses or any(status not in (0, 10, 20) for status in statuses):
        raise argparse.ArgumentTypeError("statuses must be 0, 10, 20, bad, or crash")
    return statuses


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("statuses", type=parse_statuses)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    statuses: list[int] = parse_args(argv).statuses
    native_pid = os.getpid()
    emit(
        {
            "schema": HEADER_SCHEMA,
            "cadical_version": "3.0.0",
            "native_pid": native_pid,
            "variables": 256,
            "key_variables": 256,
            "conflict_limit_per_query": 4096,
            "query_limit": 512,
            "seed": 0,
            "candidate_hex": CANDIDATE_HEX,
            "initial_mask_hex": PARENT_M240_MASK_HEX,
            "initial_width": 240,
            "active_generation": 0,
            "feed_order_sha256": FEED_ORDER_SHA256,
            "initial_selector_generation": INITIAL_SELECTOR_GENERATION,
            "initial_selector_order_sha256": FROZEN_SELECTOR_ORDER_SHA256,
            "injected_clause_sha256": PARENT_M240_CLAUSE_SHA256,
            "command_schema": COMMAND_SCHEMA,
            "receipt_schema": RECEIPT_SCHEMA,
            "target_or_reveal_consumed": False,
            "scientific_timeout": None,
        }
    )
    active = PARENT_M240_MASK_HEX
    active_generation = 0
    cumulative = {"conflicts": 0, "decisions": 0, "propagations": 0}
    counts = {"sat": 0, "unsat": 0, "unknown": 0, "adopted": 0}
    query_count = 0
    for raw in sys.stdin:
        command = json.loads(raw)
        if command.get("command") == "stop":
            emit(
                {
                    "schema": FOOTER_SCHEMA,
                    "native_pid": native_pid,
                    "append_only": True,
                    "explicit_terminal": True,
                    "terminal_reason": "controller_stop",
                    "terminal_detail": command.get("reason"),
                    "initial_width": 240,
                    "final_active_mask_hex": active,
                    "final_width": width(active),
                    "query_count": query_count,
                    "next_sequence": int(command["sequence"]) + 1,
                    "active_generation": active_generation,
                    "sat_count": counts["sat"],
                    "unsat_count": counts["unsat"],
                    "unknown_count": counts["unknown"],
                    "adopted_core_count": counts["adopted"],
                    "total_conflicts": cumulative["conflicts"],
                    "total_decisions": cumulative["decisions"],
                    "total_propagations": cumulative["propagations"],
                    "injected_clause_sha256": PARENT_M240_CLAUSE_SHA256,
                }
            )
            return 0
        if query_count >= len(statuses):
            return 3
        status = statuses[query_count]
        if status == -1:
            sys.stdout.write('{"schema":"paid-but-malformed"}\n')
            sys.stdout.flush()
            return 0
        crash_after_receipt = status == -2
        if crash_after_receipt:
            status = 0
        active_before = active
        query = difference(active_before, str(command["attempted_drop_mask_hex"]))
        delta = {
            "conflicts": 4096 if status == 0 else 1 if status == 20 else 0,
            "decisions": 10 + query_count,
            "propagations": 100 + query_count,
        }
        for key in cumulative:
            cumulative[key] += delta[key]
        result_core = query if status == 20 else ZERO_MASK_HEX
        active_generation_before = active_generation
        if status == 20:
            active = query
            active_generation += 1
            counts["unsat"] += 1
            counts["adopted"] += 1
        elif status == 10:
            counts["sat"] += 1
        else:
            counts["unknown"] += 1
        emit(
            {
                "schema": RECEIPT_SCHEMA,
                "native_pid": native_pid,
                "command_sequence": command["sequence"],
                "command_id": command["command_id"],
                "previous_receipt_sequence": command["previous_receipt_sequence"],
                "policy_label": command["policy_label"],
                "context_label": command["context_label"],
                "phase": command["phase"],
                "attempted_count": command["attempted_count"],
                "mask_attempt_ordinal": command["mask_attempt_ordinal"],
                "retry_of_sequence": command["retry_of_sequence"],
                "parent_id": command["parent_id"],
                "child_index": command["child_index"],
                "depth": command["depth"],
                "expected_selector_generation": command["expected_selector_generation"],
                "expected_selector_order_sha256": command[
                    "expected_selector_order_sha256"
                ],
                "observed_selector_generation": command["expected_selector_generation"],
                "observed_selector_order_sha256": command[
                    "expected_selector_order_sha256"
                ],
                "selector_reload_status": (
                    "unchanged" if query_count == 0 else "metadata_advanced"
                ),
                "active_generation_before": active_generation_before,
                "active_generation_after": active_generation,
                "active_mask_before_hex": active_before,
                "attempted_drop_mask_hex": command["attempted_drop_mask_hex"],
                "query_mask_hex": query,
                "query_width": width(query),
                "status": status,
                "result_core_mask_hex": result_core,
                "result_core_width": width(result_core),
                "active_mask_after_hex": active,
                "active_width_after": width(active),
                "adopted_core": status == 20,
                "delta_conflicts": delta["conflicts"],
                "delta_decisions": delta["decisions"],
                "delta_propagations": delta["propagations"],
                "cumulative_conflicts": cumulative["conflicts"],
                "cumulative_decisions": cumulative["decisions"],
                "cumulative_propagations": cumulative["propagations"],
                "wall_microseconds": 1000 + query_count,
                "key_model_hex": CANDIDATE_HEX if status == 10 else None,
                "public_verification_required": status == 10,
            }
        )
        query_count += 1
        if crash_after_receipt:
            return 23
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
