#!/usr/bin/env python3
"""Zero-science tests for the O1C-0237 read-only matched analyzer."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
from typing import Any, Mapping, Sequence, cast
import unittest

import analyze_o1c0237 as target


NATIVE_PID = 23_700
INITIAL_GENERATION = 1698
NATURAL_HASH = "a" * 64
STATIC_FULL_HASH = "b" * 64
STATIC_QUERY_HASH = "c" * 64
DYNAMIC_FULL_HASH = "d" * 64
DYNAMIC_QUERY_HASH = "e" * 64
QUERY_MASK = "ff" * 29 + "00" * 3


def header(*, native_pid: int = NATIVE_PID) -> dict[str, object]:
    return {
        "schema": "o1c0210-assumption-feed-crossover-header-v1",
        "cadical_version": "3.0.0",
        "native_pid": native_pid,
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
        "feed_order_sha256": NATURAL_HASH,
        "initial_selector_generation": INITIAL_GENERATION,
        "initial_selector_order_sha256": STATIC_FULL_HASH,
        "injected_clause_sha256": "f" * 64,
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
    native_pid: int = NATIVE_PID,
) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    cumulative_conflicts = 0
    cumulative_decisions = 0
    cumulative_propagations = 0
    for sequence in range(count):
        conflicts = 10
        decisions = 40
        propagations = 100
        wall = 1_000 * baseline_wall_factor
        if green_block and 200 <= sequence <= 207:
            decisions = 20
            propagations = 200
            wall = 2_000 * baseline_wall_factor
        cumulative_conflicts += conflicts
        cumulative_decisions += decisions
        cumulative_propagations += propagations
        selector_hash = STATIC_FULL_HASH if sequence < 200 else DYNAMIC_FULL_HASH
        source = "natural-feed" if sequence < 192 else "selector"
        rows.append(
            {
                "schema": "synthetic-receipt-v1",
                "native_pid": native_pid,
                "command_sequence": sequence,
                "previous_receipt_sequence": None if sequence == 0 else sequence - 1,
                "policy_label": "assumption_crossover_m238",
                "context_label": "m238_p200_p18",
                "phase": "motif",
                "attempted_count": sequence + 1,
                "mask_attempt_ordinal": sequence + 1,
                "retry_of_sequence": None if sequence == 0 else sequence - 1,
                "parent_id": "m240_parent",
                "child_index": 0,
                "depth": 1,
                "expected_selector_generation": INITIAL_GENERATION + sequence,
                "observed_selector_generation": INITIAL_GENERATION + sequence,
                "expected_selector_order_sha256": selector_hash,
                "observed_selector_order_sha256": selector_hash,
                "selector_reload_status": (
                    "unchanged" if sequence == 0 else "metadata_advanced"
                ),
                "assumption_order_source": source,
                "assumption_order_sha256": (
                    NATURAL_HASH if source == "natural-feed" else selector_hash
                ),
                "assumption_count": 238,
                "active_generation_before": 0,
                "active_generation_after": 0,
                "active_mask_before_hex": "ff" * 30 + "00" * 2,
                "attempted_drop_mask_hex": "00" * 31 + "03",
                "query_mask_hex": QUERY_MASK,
                "query_width": 238,
                "status": 0,
                "result_core_mask_hex": "00" * 32,
                "result_core_width": 0,
                "active_mask_after_hex": "ff" * 30 + "00" * 2,
                "active_width_after": 240,
                "adopted_core": False,
                "delta_conflicts": conflicts,
                "delta_decisions": decisions,
                "delta_propagations": propagations,
                "cumulative_conflicts": cumulative_conflicts,
                "cumulative_decisions": cumulative_decisions,
                "cumulative_propagations": cumulative_propagations,
                "wall_microseconds": wall,
                "key_model_hex": None,
                "public_verification_required": False,
            }
        )
    return rows


def footer(rows: SequenceMapping, native_pid: int) -> dict[str, object]:
    return {
        "schema": "synthetic-footer-v1",
        "native_pid": native_pid,
        "query_count": len(rows),
        "total_conflicts": sum(cast(int, row["delta_conflicts"]) for row in rows),
        "total_decisions": sum(cast(int, row["delta_decisions"]) for row in rows),
        "total_propagations": sum(
            cast(int, row["delta_propagations"]) for row in rows
        ),
    }


SequenceMapping = list[dict[str, object]]


def canonical_lines(rows: Sequence[Mapping[str, object]]) -> bytes:
    return b"".join(target.SCORING.canonical(row) + b"\n" for row in rows)


def projection_sha(rows: Sequence[Mapping[str, object]]) -> str:
    projection = [
        {field: row[field] for field in target.CONTROL_PARITY_FIELDS}
        for row in rows[:200]
    ]
    return target.sha256_bytes(target.SCORING.canonical(projection))


def write_trace(
    path: Path,
    rows: SequenceMapping,
    *,
    with_footer: bool,
    native_pid: int = NATIVE_PID,
) -> None:
    objects: list[Mapping[str, object]] = [header(native_pid=native_pid), *rows]
    if with_footer:
        objects.append(footer(rows, native_pid))
    path.write_bytes(canonical_lines(objects))


def ack_rows(count: int) -> SequenceMapping:
    rows: SequenceMapping = []
    for sequence in range(count):
        dynamic = sequence >= 199
        full_hash = DYNAMIC_FULL_HASH if dynamic else STATIC_FULL_HASH
        query_hash = DYNAMIC_QUERY_HASH if dynamic else STATIC_QUERY_HASH
        generation = INITIAL_GENERATION + sequence + 1
        publish_for = sequence + 1 if sequence < 511 else None
        ingest = {
            "order_changed": sequence == 191,
            "previous_selector_generation": generation - 1,
            "publish_for_sequence": publish_for,
            "receipt_ingested": True,
            "receipt_sequence": sequence,
            "selector_generation": generation,
            "selector_order_sha256": full_hash,
            "terminal_status": None,
        }
        rows.append(
            {
                "schema": target.ACK_SCHEMA,
                "receipt_sequence": sequence,
                "publish_for_sequence": publish_for,
                "terminal_status": None,
                "selector_generation": generation,
                "selector_order_sha256": full_hash,
                "selector_query_order_sha256": query_hash,
                "selector_query_order_count": 238,
                "order_fsynced_before_metadata": True,
                "metadata_fsynced_before_controller_ack": True,
                "ack_fsynced_before_next_command": True,
                "controller_ingest": ingest,
            }
        )
    return rows


def write_checkpoint(
    path: Path,
    receipt_rows: SequenceMapping,
    acks: SequenceMapping,
    full_control_projection_sha256: str,
) -> None:
    sequence = len(receipt_rows) - 1
    receipt = receipt_rows[-1]
    adaptive_event = {
        "schema": "synthetic-adaptive-policy-event-v1",
        "sequence": sequence,
        "pair_complete": False,
    }
    last_attempt = {
        "sequence": sequence,
        "status": receipt["status"],
        "assumption_order_source": receipt["assumption_order_source"],
        "assumption_order_sha256": receipt["assumption_order_sha256"],
        "assumption_count": receipt["assumption_count"],
        "query_mask_hex": receipt["query_mask_hex"],
        "query_width": receipt["query_width"],
        "delta_conflicts": receipt["delta_conflicts"],
        "delta_decisions": receipt["delta_decisions"],
        "delta_propagations": receipt["delta_propagations"],
        "cumulative_conflicts": receipt["cumulative_conflicts"],
        "cumulative_decisions": receipt["cumulative_decisions"],
        "cumulative_propagations": receipt["cumulative_propagations"],
        "controller_ingest": {"adaptive_policy": adaptive_event},
        "selector_ack": acks[-1],
    }
    checkpoint = {
        "schema": target.CHECKPOINT_SCHEMA,
        "attempt_id": target.ATTEMPT_ID,
        "recorded_at": "2026-07-24T12:00:00+02:00",
        "native_pid": NATIVE_PID,
        "attempt_count": len(receipt_rows),
        "last_attempt": last_attempt,
        "terminal": None,
        "selector_generation": acks[-1]["selector_generation"],
        "selector_order_sha256": acks[-1]["selector_order_sha256"],
        "policy_state": {
            "schema": "synthetic-policy-v1",
            "next_sequence": len(receipt_rows),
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
        "pre_adaptive_control": {
            "required_count": 200,
            "matched_count": min(len(receipt_rows), 200),
            "projection_sha256": full_control_projection_sha256,
        },
        "bounded_checkpoint": True,
        "target_or_reveal_consumed": False,
    }
    path.write_bytes(target.SCORING.canonical(checkpoint) + b"\n")


class Fixture:
    def __init__(self, directory: Path, count: int) -> None:
        self.candidate = directory / "candidate.jsonl"
        self.checkpoint = directory / "checkpoint.json"
        self.control = directory / "control.jsonl"
        self.acks = directory / "acks.jsonl"
        self.candidate_rows = receipts(count, green_block=True)
        self.ack_rows = ack_rows(count)
        write_trace(self.candidate, self.candidate_rows, with_footer=False)
        control_rows = receipts(
            max(count, 200),
            green_block=False,
            baseline_wall_factor=2,
            native_pid=NATIVE_PID + 1,
        )
        write_trace(
            self.control,
            control_rows,
            with_footer=True,
            native_pid=NATIVE_PID + 1,
        )
        self.acks.write_bytes(canonical_lines(self.ack_rows))
        write_checkpoint(
            self.checkpoint,
            self.candidate_rows,
            self.ack_rows,
            projection_sha(control_rows),
        )

    def analyze(
        self,
        *,
        retrospective_receipts: int | None = None,
    ) -> dict[str, Any]:
        return cast(
            dict[str, Any],
            target.build_analysis(
                self.candidate,
                self.checkpoint,
                self.control,
                self.acks,
                retrospective_receipts=retrospective_receipts,
            ),
        )


class AnalyzerTests(unittest.TestCase):
    def test_attempt_and_private_default_path_identity(self) -> None:
        self.assertEqual(target.ATTEMPT_ID, "O1C-0237")
        self.assertEqual(target.SCHEMA, "o1c0237-read-only-matched-analysis-v1")
        self.assertEqual(target.CANDIDATE_LIVE.parent, target.HERE / "runtime")
        self.assertEqual(
            target.CANDIDATE_LIVE.name,
            "O1C0237_ADAPTIVE_ASSUMPTION_LIVE.jsonl",
        )
        self.assertEqual(
            target.CANDIDATE_CHECKPOINT.name,
            "O1C0237_ADAPTIVE_ASSUMPTION_CHECKPOINT.json",
        )
        self.assertEqual(
            target.CANDIDATE_ACKS.name,
            "O1C0237_ADAPTIVE_ASSUMPTION_ACKS.jsonl",
        )
        self.assertEqual(
            target.SEALED_ANALYZER.name,
            "analyze_o1c0236.py",
        )
        self.assertIs(target.SCORING, target.SEALED.SCORING)
        self.assertEqual(
            target.CONTROL_PREFIX_PROJECTION_SHA256,
            "4d453b311671c8ade4f68ff6f15cdcbf14993d06a27c94f42a84fc8dc6a0ec9b",
        )

    def test_minimal_matched_dynamic_actuation_chain(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            fixture = Fixture(Path(raw), 208)
            analysis = fixture.analyze()

        self.assertEqual(analysis["attempt_id"], "O1C-0237")
        self.assertEqual(analysis["control_attempt_id"], "O1C-0213")
        self.assertEqual(analysis["schema"], target.SCHEMA)
        self.assertEqual(analysis["boundary"]["matched_block_count"], 2)
        self.assertEqual(
            analysis["aggregate"]["route_pair_census"],
            {"GREEN|NOT_GREEN": 1, "NOT_GREEN|NOT_GREEN": 1},
        )
        candidate = analysis["aggregate"]["candidate"]
        self.assertEqual(
            candidate["GREEN_regimes"],
            [{"sequence_start": 200, "sequence_end": 207, "block_count": 1}],
        )
        self.assertEqual(candidate["first_GREEN"]["attempts_from_r192"], 16)
        self.assertIsNotNone(candidate["K_maximum"])
        self.assertEqual(
            candidate["cumulative_r192_through_analysis_end"]["conflicts"],
            160,
        )
        self.assertEqual(analysis["candidate_endpoint"]["status_counts"]["0"], 208)

        actuation = analysis["assumption_actuation"]
        self.assertEqual(actuation["completed_actuation_proof_count"], 16)
        self.assertEqual(actuation["first_dynamic_native_sequence"], 200)
        first = actuation["selector_native_links"][0]
        self.assertEqual(first["sequence"], 192)
        self.assertEqual(first["published_by_ack_sequence"], 191)
        self.assertEqual(first["full_order_sha256"], STATIC_FULL_HASH)
        self.assertEqual(first["query_order_sha256"], STATIC_QUERY_HASH)
        self.assertTrue(first["publication_durability_chain_complete"])
        self.assertTrue(first["actuation_proof_complete"])
        first_dynamic = actuation["selector_native_links"][8]
        self.assertEqual(first_dynamic["sequence"], 200)
        self.assertEqual(first_dynamic["published_by_ack_sequence"], 199)
        self.assertEqual(first_dynamic["full_order_sha256"], DYNAMIC_FULL_HASH)
        self.assertEqual(first_dynamic["query_order_sha256"], DYNAMIC_QUERY_HASH)

        pending = actuation["pending_next_publication"]
        self.assertEqual(pending["sequence"], 208)
        self.assertTrue(pending["publication_durability_chain_complete"])
        self.assertTrue(pending["selector_assumption_actuation_pending"])
        self.assertFalse(pending["actuation_proof_complete"])
        self.assertEqual(actuation["pending_next_actuation"], pending)
        self.assertEqual(
            analysis["bounded_snapshot"]["checkpoint_attempt_count"],
            208,
        )
        parity = analysis["pre_adaptive_control_parity"]
        self.assertEqual(parity["compared_receipts"], 200)
        self.assertEqual(parity["exact_equalities"], 8_000)
        self.assertTrue(parity["complete"])
        self.assertFalse(analysis["bounded_snapshot"]["runtime_files_written"])
        self.assertFalse(analysis["bounded_snapshot"]["target_or_reveal_read"])

    def test_pre_crossover_publication_is_not_claimed_as_actuation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            analysis = Fixture(Path(raw), 64).analyze()
        actuation = analysis["assumption_actuation"]
        pending = actuation["pending_next_publication"]
        self.assertEqual(pending["sequence"], 64)
        self.assertFalse(pending["selector_assumption_actuation_pending"])
        self.assertIsNone(actuation["pending_next_actuation"])

    def test_later_checkpoint_can_authenticate_exact_fixed_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            fixture = Fixture(Path(raw), 209)
            later = fixture.candidate_rows[208]
            later["delta_decisions"] = 1_000_000
            later["cumulative_decisions"] = (
                cast(int, fixture.candidate_rows[207]["cumulative_decisions"])
                + 1_000_000
            )
            write_trace(fixture.candidate, fixture.candidate_rows, with_footer=False)
            checkpoint = json.loads(fixture.checkpoint.read_bytes())
            write_checkpoint(
                fixture.checkpoint,
                fixture.candidate_rows,
                fixture.ack_rows,
                checkpoint["pre_adaptive_control"]["projection_sha256"],
            )
            candidate_source = fixture.candidate.read_bytes()
            ack_source = fixture.acks.read_bytes()
            expected_candidate = canonical_lines(
                [header(), *fixture.candidate_rows[:208]]
            )
            expected_acks = canonical_lines(fixture.ack_rows[:208])
            self.assertEqual(
                candidate_source[: len(expected_candidate)],
                expected_candidate,
            )
            self.assertEqual(ack_source[: len(expected_acks)], expected_acks)

            analysis = fixture.analyze(retrospective_receipts=208)

        self.assertEqual(analysis["candidate_endpoint"]["receipt_count"], 208)
        self.assertEqual(analysis["boundary"]["analysis_sequence_end"], 207)
        self.assertEqual(analysis["boundary"]["matched_block_count"], 2)
        self.assertEqual(
            analysis["aggregate"]["candidate"][
                "cumulative_r192_through_analysis_end"
            ]["decisions"],
            480,
        )
        bounded = analysis["bounded_snapshot"]
        self.assertEqual(bounded["mode"], "authenticated-retrospective-fixed-prefix")
        self.assertEqual(bounded["checkpoint_attempt_count"], 209)
        self.assertEqual(bounded["selected_receipt_count"], 208)
        self.assertEqual(bounded["selected_last_sequence"], 207)
        self.assertTrue(bounded["retrospective_prefix"])
        self.assertEqual(
            bounded["candidate_selected_prefix_bytes"],
            len(expected_candidate),
        )
        self.assertEqual(
            bounded["candidate_selected_prefix_sha256"],
            target.sha256_bytes(expected_candidate),
        )
        self.assertEqual(
            bounded["candidate_source_sha256"],
            target.sha256_bytes(candidate_source),
        )
        self.assertTrue(bounded["candidate_selected_bytes_are_exact_source_prefix"])
        self.assertEqual(
            bounded["candidate_bytes_excluded_after_selected_prefix"],
            len(candidate_source) - len(expected_candidate),
        )
        self.assertEqual(
            bounded["ack_selected_prefix_sha256"],
            target.sha256_bytes(expected_acks),
        )
        self.assertEqual(
            bounded["ack_source_sha256"],
            target.sha256_bytes(ack_source),
        )
        self.assertTrue(bounded["ack_selected_bytes_are_exact_source_prefix"])
        self.assertEqual(
            bounded["ack_bytes_excluded_after_selected_prefix"],
            len(ack_source) - len(expected_acks),
        )
        self.assertEqual(
            bounded["post_boundary_candidate_bytes_supplied_to_sealed_analyzer"],
            0,
        )
        self.assertEqual(
            bounded["post_boundary_ack_bytes_supplied_to_sealed_analyzer"],
            0,
        )
        self.assertEqual(
            bounded["sealed_checkpoint_projection_fields"],
            ["attempt_count"],
        )
        self.assertFalse(bounded["sealed_checkpoint_projection_persisted"])
        policy = analysis["candidate_policy_state"]
        self.assertFalse(policy["available_at_selected_boundary"])
        self.assertTrue(policy["not_used_for_scoring_or_actuation_proof"])
        pending = analysis["assumption_actuation"]["pending_next_publication"]
        self.assertEqual(pending["sequence"], 208)
        self.assertTrue(
            pending["native_receipt_observation_pending_at_selected_boundary"]
        )
        self.assertTrue(pending["later_native_receipt_observation_out_of_scope"])
        self.assertFalse(pending["native_receipt_observation_pending"])
        self.assertEqual(
            analysis["provenance"]["candidate_live"]["sha256"],
            target.sha256_bytes(expected_candidate),
        )

    def test_retrospective_prefix_requires_a_completed_fixed_block(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            fixture = Fixture(Path(raw), 209)
            with self.assertRaisesRegex(target.AnalysisError, "fixed block"):
                fixture.analyze(retrospective_receipts=207)
            with self.assertRaisesRegex(target.AnalysisError, "later"):
                fixture.analyze(retrospective_receipts=216)

    def test_incomplete_append_tails_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            fixture = Fixture(Path(raw), 208)
            candidate_tail = b'{"incomplete_candidate":'
            ack_tail = b'{"incomplete_ack":'
            with fixture.candidate.open("ab") as output:
                output.write(candidate_tail)
            with fixture.acks.open("ab") as output:
                output.write(ack_tail)
            analysis = fixture.analyze()
        snapshot = analysis["bounded_snapshot"]
        self.assertEqual(
            snapshot["candidate_trailing_incomplete_bytes_excluded"],
            len(candidate_tail),
        )
        self.assertEqual(
            snapshot["ack_trailing_incomplete_bytes_excluded"],
            len(ack_tail),
        )
        self.assertEqual(snapshot["candidate_receipts_selected"], 208)

    def test_wrong_attempt_id_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            fixture = Fixture(Path(raw), 64)
            checkpoint = json.loads(fixture.checkpoint.read_bytes())
            checkpoint["attempt_id"] = "O1C-0236"
            fixture.checkpoint.write_bytes(
                target.SCORING.canonical(checkpoint) + b"\n"
            )
            with self.assertRaisesRegex(target.AnalysisError, "attempt ID"):
                fixture.analyze()

    def test_output_is_immutable_and_never_inside_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            output = Path(raw) / "analysis.json"
            target.write_output(output, b"{}\n")
            self.assertEqual(output.read_bytes(), b"{}\n")
            self.assertEqual(output.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(target.AnalysisError):
                target.write_output(output, b"{}\n")
        with self.assertRaisesRegex(target.AnalysisError, "outside"):
            target.write_output(target.HERE / "runtime/analysis.json", b"{}\n")

    def test_mixed_checkpoint_native_or_last_receipt_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            fixture = Fixture(Path(raw), 64)
            checkpoint = json.loads(fixture.checkpoint.read_bytes())
            checkpoint["native_pid"] = NATIVE_PID + 99
            fixture.checkpoint.write_bytes(
                target.SCORING.canonical(checkpoint) + b"\n"
            )
            with self.assertRaisesRegex(target.AnalysisError, "native PID"):
                fixture.analyze()

        with tempfile.TemporaryDirectory() as raw:
            fixture = Fixture(Path(raw), 64)
            checkpoint = json.loads(fixture.checkpoint.read_bytes())
            checkpoint["last_attempt"]["delta_decisions"] += 1
            fixture.checkpoint.write_bytes(
                target.SCORING.canonical(checkpoint) + b"\n"
            )
            with self.assertRaisesRegex(target.AnalysisError, "durable receipt"):
                fixture.analyze()


if __name__ == "__main__":
    unittest.main()
