#!/usr/bin/env python3
"""Process-free tests for the O1C-0236 read-only matched analyzer."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
from typing import Any, cast
import unittest
from unittest import mock

import analyze_o1c0236 as target


def header() -> dict[str, object]:
    return {
        "schema": "o1c0210-assumption-feed-crossover-header-v1",
        "cadical_version": "3.0.0",
        "native_pid": 123,
        "variables": 259_616,
        "key_variables": 256,
        "conflict_limit_per_query": 4096,
        "query_limit": 512,
        "seed": 0,
        "assumption_feed_mode": "selector-crossover",
        "assumption_crossover_sequence": 192,
        "candidate_hex": "00" * 32,
        "initial_mask_hex": "ff" * 30 + "00" * 2,
        "initial_width": 240,
        "active_generation": 0,
        "feed_order_sha256": "a" * 64,
        "initial_selector_generation": 1698,
        "initial_selector_order_sha256": "b" * 64,
        "injected_clause_sha256": "c" * 64,
        "command_schema": "synthetic-command-v1",
        "receipt_schema": "synthetic-receipt-v1",
        "target_or_reveal_consumed": False,
        "scientific_timeout": None,
    }


def receipts(
    count: int,
    *,
    green_block: bool,
    baseline_wall_factor: int = 1,
) -> list[dict[str, object]]:
    result: list[dict[str, object]] = []
    cumulative_conflicts = 0
    cumulative_decisions = 0
    cumulative_propagations = 0
    for sequence in range(count):
        conflicts = 10
        decisions = 40
        propagations = 100
        wall = 1_000 * baseline_wall_factor
        if green_block and 192 <= sequence <= 199:
            decisions = 20
            propagations = 200
            wall = 2_000 * baseline_wall_factor
        cumulative_conflicts += conflicts
        cumulative_decisions += decisions
        cumulative_propagations += propagations
        selector_hash = "b" * 64 if sequence < 200 else "d" * 64
        assumption_source = "natural-feed" if sequence < 192 else "selector"
        assumption_hash = (
            "a" * 64
            if assumption_source == "natural-feed"
            else selector_hash
        )
        result.append(
            {
                "schema": "synthetic-receipt-v1",
                "native_pid": 123,
                "command_sequence": sequence,
                "previous_receipt_sequence": None if sequence == 0 else sequence - 1,
                "expected_selector_generation": 1698 + sequence,
                "observed_selector_generation": 1698 + sequence,
                "expected_selector_order_sha256": selector_hash,
                "observed_selector_order_sha256": selector_hash,
                "assumption_order_source": assumption_source,
                "assumption_order_sha256": assumption_hash,
                "assumption_count": 238,
                "status": 0,
                "delta_conflicts": conflicts,
                "delta_decisions": decisions,
                "delta_propagations": propagations,
                "cumulative_conflicts": cumulative_conflicts,
                "cumulative_decisions": cumulative_decisions,
                "cumulative_propagations": cumulative_propagations,
                "wall_microseconds": wall,
                "result_core_width": 0,
                "key_model_hex": None,
                "public_verification_required": False,
            }
        )
    return result


def footer(rows: list[dict[str, object]]) -> dict[str, object]:
    return {
        "schema": "synthetic-footer-v1",
        "query_count": len(rows),
        "total_conflicts": sum(cast(int, row["delta_conflicts"]) for row in rows),
        "total_decisions": sum(cast(int, row["delta_decisions"]) for row in rows),
        "total_propagations": sum(
            cast(int, row["delta_propagations"]) for row in rows
        ),
    }


def write_trace(
    path: Path,
    rows: list[dict[str, object]],
    *,
    with_footer: bool = False,
) -> None:
    objects: list[dict[str, object]] = [header(), *rows]
    if with_footer:
        objects.append(footer(rows))
    path.write_bytes(
        b"".join(target.SCORING.canonical(row) + b"\n" for row in objects)
    )


def write_checkpoint(path: Path, rows: list[dict[str, object]]) -> None:
    sequence = len(rows) - 1
    checkpoint = {
        "schema": "synthetic-checkpoint-v1",
        "attempt_count": len(rows),
        "target_or_reveal_consumed": False,
        "last_attempt": {
            "sequence": sequence,
            "status": rows[-1]["status"],
            "controller_ingest": {
                "adaptive_policy": {
                    "schema": "synthetic-policy-event-v1",
                    "sequence": sequence,
                    "pair_complete": False,
                }
            },
        },
        "policy_state": {
            "schema": "synthetic-policy-v1",
            "next_sequence": len(rows),
            "completed_pairs": 0,
            "carriers": [0, 3, -2],
            "current_block_start": None,
            "current_block_row_count": 0,
            "current_pair_index": None,
            "current_pair_plus_score": None,
            "current_pair_minus_score": None,
            "baseline_score": None,
            "exploit_score": None,
            "failure_hashes": [],
            "terminal_status": None,
        },
    }
    path.write_bytes(target.SCORING.canonical(checkpoint) + b"\n")


def write_acks(path: Path, rows: list[dict[str, object]]) -> None:
    acks: list[dict[str, object]] = []
    for sequence, row in enumerate(rows):
        publish_for = sequence + 1 if sequence < 511 else None
        selector_hash = "b" * 64 if sequence < 199 else "d" * 64
        query_hash = "c" * 64 if sequence < 199 else "e" * 64
        generation = 1699 + sequence
        terminal_status = (
            row["status"] if row["status"] in (10, 20) else None
        )
        acks.append(
            {
                "schema": "o1c0236-adaptive-selector-ack-v1",
                "receipt_sequence": sequence,
                "publish_for_sequence": publish_for,
                "terminal_status": terminal_status,
                "selector_generation": generation,
                "selector_order_sha256": selector_hash,
                "selector_query_order_sha256": query_hash,
                "selector_query_order_count": 238,
                "order_fsynced_before_metadata": True,
                "metadata_fsynced_before_controller_ack": True,
                "ack_fsynced_before_next_command": True,
                "controller_ingest": {
                    "order_changed": sequence == 199,
                    "previous_selector_generation": generation - 1,
                    "publish_for_sequence": publish_for,
                    "receipt_ingested": True,
                    "receipt_sequence": sequence,
                    "selector_generation": generation,
                    "selector_order_sha256": selector_hash,
                    "terminal_status": terminal_status,
                },
            }
        )
    path.write_bytes(
        b"".join(target.SCORING.canonical(row) + b"\n" for row in acks)
    )


class AnalyzerTests(unittest.TestCase):
    def build_fixture(
        self,
        directory: Path,
        *,
        candidate_count: int,
        candidate_green: bool,
    ) -> tuple[Path, Path, Path, Path]:
        candidate = directory / "candidate.jsonl"
        control = directory / "control.jsonl"
        checkpoint = directory / "checkpoint.json"
        acks = directory / "acks.jsonl"
        candidate_rows = receipts(candidate_count, green_block=candidate_green)
        control_rows = receipts(
            512,
            green_block=False,
            baseline_wall_factor=2,
        )
        write_trace(candidate, candidate_rows)
        write_trace(control, control_rows, with_footer=True)
        write_checkpoint(checkpoint, candidate_rows)
        write_acks(acks, candidate_rows)
        return candidate, checkpoint, control, acks

    def test_incomplete_prefix_is_valid_and_has_no_matched_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = Path(raw_directory)
            candidate, checkpoint, control, acks = self.build_fixture(
                directory,
                candidate_count=64,
                candidate_green=False,
            )
            analysis = cast(
                dict[str, Any],
                target.build_analysis(candidate, checkpoint, control, acks),
            )
            self.assertEqual(analysis["classification"], "PRE_ADAPTIVE")
            boundary = analysis["boundary"]
            self.assertIsInstance(boundary, dict)
            self.assertEqual(boundary["matched_block_count"], 0)
            self.assertEqual(boundary["next_fixed_boundary_sequence_end"], 199)
            aggregate = analysis["aggregate"]
            self.assertIsInstance(aggregate, dict)
            candidate_summary = aggregate["candidate"]
            self.assertIsInstance(candidate_summary, dict)
            self.assertIsNone(candidate_summary["first_GREEN"])
            actuation = analysis["assumption_actuation"]
            self.assertEqual(actuation["selector_native_link_count"], 0)
            self.assertEqual(
                actuation["pending_next_actuation"]["sequence"],
                64,
            )

    def test_first_matched_block_uses_independent_baselines(self) -> None:
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = Path(raw_directory)
            candidate, checkpoint, control, acks = self.build_fixture(
                directory,
                candidate_count=200,
                candidate_green=True,
            )
            analysis = cast(
                dict[str, Any],
                target.build_analysis(candidate, checkpoint, control, acks),
            )
            boundary = analysis["boundary"]
            self.assertIsInstance(boundary, dict)
            self.assertEqual(boundary["matched_block_count"], 1)
            matched = analysis["matched_blocks"]
            self.assertIsInstance(matched, list)
            block = matched[0]
            self.assertEqual(block["route_pair"], "GREEN|NOT_GREEN")
            candidate_record = block["candidate"]
            control_record = block["control"]
            self.assertIsInstance(candidate_record, dict)
            self.assertIsInstance(control_record, dict)
            candidate_score = candidate_record["score"]
            control_score = control_record["score"]
            self.assertIsInstance(candidate_score, dict)
            self.assertIsInstance(control_score, dict)
            self.assertEqual(candidate_score["routing_state"], "GREEN")
            self.assertEqual(control_score["routing_state"], "NOT_GREEN")
            aggregate = analysis["aggregate"]
            self.assertIsInstance(aggregate, dict)
            self.assertEqual(
                aggregate["route_pair_census"],
                {"GREEN|NOT_GREEN": 1},
            )
            candidate_summary = aggregate["candidate"]
            self.assertIsInstance(candidate_summary, dict)
            self.assertEqual(
                candidate_summary["route_census"],
                {
                    "GREEN": 1,
                    "STRUCTURAL_GREEN_COST_CONTENDED": 0,
                    "NOT_GREEN": 0,
                },
            )
            self.assertEqual(
                candidate_summary["GREEN_regimes"],
                [{"sequence_start": 192, "sequence_end": 199, "block_count": 1}],
            )
            self.assertEqual(
                candidate_summary["first_GREEN"]["attempts_from_r192"],
                8,
            )
            policy = analysis["candidate_policy_state"]
            self.assertIsInstance(policy, dict)
            self.assertEqual(
                policy["carrier_summary"],
                {"count": 3, "nonzero": 2, "minimum": -2, "maximum": 3, "l1": 5},
            )
            actuation = analysis["assumption_actuation"]
            self.assertEqual(actuation["selector_native_link_count"], 8)
            self.assertEqual(actuation["first_selector_native_sequence"], 192)
            self.assertIsNone(actuation["first_dynamic_native_sequence"])
            self.assertEqual(
                actuation["pending_next_actuation"],
                {
                    "sequence": 200,
                    "published_by_ack_sequence": 199,
                    "selector_generation": 1898,
                    "full_order_sha256": "d" * 64,
                    "query_order_sha256": "e" * 64,
                    "query_order_count": 238,
                    "changed_from_static_O1_order": True,
                    "order_changed_from_previous": True,
                    "durability_chain_complete": True,
                    "native_receipt_linked": False,
                },
            )

    def test_first_dynamic_order_is_linked_to_native_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = Path(raw_directory)
            candidate, checkpoint, control, acks = self.build_fixture(
                directory,
                candidate_count=201,
                candidate_green=True,
            )
            analysis = cast(
                dict[str, Any],
                target.build_analysis(candidate, checkpoint, control, acks),
            )
            actuation = analysis["assumption_actuation"]
            self.assertEqual(actuation["selector_native_link_count"], 9)
            self.assertEqual(actuation["first_dynamic_native_sequence"], 200)
            self.assertEqual(actuation["dynamic_native_sequence_count"], 1)
            dynamic = actuation["selector_native_links"][-1]
            self.assertEqual(dynamic["sequence"], 200)
            self.assertEqual(dynamic["published_by_ack_sequence"], 199)
            self.assertEqual(dynamic["full_order_sha256"], "d" * 64)
            self.assertEqual(dynamic["query_order_sha256"], "e" * 64)
            self.assertTrue(dynamic["native_receipt_linked"])

            objects = [
                json.loads(line)
                for line in candidate.read_bytes().splitlines()
            ]
            objects[201]["assumption_order_sha256"] = "f" * 64
            candidate.write_bytes(
                b"".join(target.SCORING.canonical(row) + b"\n" for row in objects)
            )
            with self.assertRaisesRegex(target.AnalysisError, "does not link"):
                target.build_analysis(candidate, checkpoint, control, acks)

    def test_gapped_trace_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = Path(raw_directory)
            candidate, checkpoint, control, acks = self.build_fixture(
                directory,
                candidate_count=64,
                candidate_green=False,
            )
            objects = [
                json.loads(line)
                for line in candidate.read_bytes().splitlines()
            ]
            objects[10]["command_sequence"] = 99
            candidate.write_bytes(
                b"".join(target.SCORING.canonical(row) + b"\n" for row in objects)
            )
            with self.assertRaisesRegex(target.AnalysisError, "gapped"):
                target.build_analysis(candidate, checkpoint, control, acks)

    def test_checkpoint_is_read_once_per_analysis_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as raw_directory:
            directory = Path(raw_directory)
            candidate, checkpoint, control, acks = self.build_fixture(
                directory,
                candidate_count=64,
                candidate_green=False,
            )
            with mock.patch.object(
                target,
                "_read_regular",
                wraps=target._read_regular,
            ) as reader:
                target.build_analysis(candidate, checkpoint, control, acks)
            checkpoint_reads = [
                call for call in reader.call_args_list if call.args[0] == checkpoint
            ]
            self.assertEqual(len(checkpoint_reads), 1)

    def test_atomic_output_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as raw_directory:
            output = Path(raw_directory) / "analysis.json"
            target.atomic_create(output, b"one\n")
            self.assertEqual(output.read_bytes(), b"one\n")
            self.assertEqual(output.stat().st_mode & 0o777, 0o444)
            with self.assertRaisesRegex(target.AnalysisError, "overwrite"):
                target.atomic_create(output, b"two\n")

    def test_completed_o1c0213_trace_loads_read_only(self) -> None:
        if not target.CONTROL_LIVE.is_file():
            self.skipTest("immutable O1C0213 control trace is not present")
        before = target.CONTROL_LIVE.stat()
        trace = target.load_trace(target.CONTROL_LIVE, "immutable O1C0213")
        after = target.CONTROL_LIVE.stat()
        self.assertEqual(len(trace.receipts), 512)
        self.assertIsNotNone(trace.footer)
        self.assertEqual(before.st_size, after.st_size)
        self.assertEqual(before.st_mtime_ns, after.st_mtime_ns)


if __name__ == "__main__":
    unittest.main()
