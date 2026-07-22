#!/usr/bin/env python3
"""Focused zero-call tests for the O1C-0173 prefix checkpoint."""

from __future__ import annotations

import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

import generate_checkpoint as GEN


class PrefixAndProtocolTests(unittest.TestCase):
    snapshot: GEN.PrefixSnapshot

    @classmethod
    def setUpClass(cls) -> None:
        cls.snapshot = GEN.read_exact_prefix()

    def test_exact_prefix_and_contiguous_status0_receipts(self) -> None:
        self.assertEqual(len(self.snapshot.raw), GEN.PREFIX_BYTES)
        self.assertEqual(GEN.sha256_bytes(self.snapshot.raw), GEN.PREFIX_SHA256)
        self.assertEqual(len(self.snapshot.lines), 33)
        self.assertEqual(len(self.snapshot.receipts), 32)
        self.assertEqual(
            [row["command_sequence"] for row in self.snapshot.receipts],
            list(range(32)),
        )
        self.assertEqual({row["status"] for row in self.snapshot.receipts}, {0})

    def test_later_appends_are_never_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            path.write_bytes(self.snapshot.raw + b'{"later":"ignored"}\n')
            reread = GEN.read_exact_prefix(path)
            self.assertEqual(reread.raw, self.snapshot.raw)
            path.write_bytes(self.snapshot.raw + b"arbitrary later append")
            reread_again = GEN.read_exact_prefix(path)
            self.assertEqual(reread_again.raw, self.snapshot.raw)

    def test_prefix_mutation_and_truncation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            changed = bytearray(self.snapshot.raw)
            changed[GEN.HEADER_BYTES + 100] ^= 1
            path.write_bytes(changed)
            with self.assertRaises(GEN.CheckpointError):
                GEN.read_exact_prefix(path)
            path.write_bytes(self.snapshot.raw[:-1])
            with self.assertRaises(GEN.CheckpointError):
                GEN.read_exact_prefix(path)

    def test_noncontiguous_or_nonzero_semantics_fail_closed(self) -> None:
        receipts = [dict(row) for row in self.snapshot.receipts]
        receipts[12]["command_sequence"] = 13
        changed = GEN.PrefixSnapshot(
            self.snapshot.raw,
            self.snapshot.lines,
            self.snapshot.header,
            tuple(receipts),
        )
        with self.assertRaises(GEN.CheckpointError):
            GEN.validate_trace(changed)
        receipts = [dict(row) for row in self.snapshot.receipts]
        receipts[31]["status"] = 20
        changed = GEN.PrefixSnapshot(
            self.snapshot.raw,
            self.snapshot.lines,
            self.snapshot.header,
            tuple(receipts),
        )
        with self.assertRaises(GEN.CheckpointError):
            GEN.validate_trace(changed)

    def test_atomic_publication_is_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "checkpoint.json"
            GEN.atomic_create(path, b"{}\n")
            self.assertEqual(path.read_bytes(), b"{}\n")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
            with self.assertRaises(GEN.CheckpointError):
                GEN.atomic_create(path, b"changed\n")


class ScoreAndCapsuleTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], GEN.build_capsule())

    def test_sealed_o1c0169_decision_is_preserved(self) -> None:
        previous = self.capsule["sealed_o1c0169_through23_decision"]
        self.assertEqual(previous["capsule_sha256"], GEN.O1C0169_CANDIDATE_SHA256)
        self.assertEqual(previous["analyzer_sha256"], GEN.O1C0169_ANALYZER_SHA256)
        self.assertEqual(previous["decision"], "NOT_GREEN")
        self.assertEqual(
            previous["routing_interpretation"], "NOT_GREEN_YET_INCONCLUSIVE"
        )
        self.assertFalse(previous["negative_routing_gate_authorized"])
        self.assertTrue(previous["preserved_without_reinterpretation"])

    def test_third_block_exact_rationals_and_floats(self) -> None:
        third = self.capsule["windows"]["third_block_24_31"]
        relative = third["relative"]
        self.assertEqual(relative["RP"]["fraction"], str(GEN.EXPECTED_THIRD_RP))
        self.assertEqual(relative["RD"]["fraction"], str(GEN.EXPECTED_THIRD_RD))
        self.assertEqual(relative["RW"]["fraction"], str(GEN.EXPECTED_THIRD_RW))
        self.assertEqual(
            relative["K_squared"]["fraction"], str(GEN.EXPECTED_THIRD_K_SQUARED)
        )
        self.assertEqual(
            (
                relative["RP"]["decimal"],
                relative["RD"]["decimal"],
                relative["RW"]["decimal"],
                relative["K"],
            ),
            GEN.EXPECTED_THIRD_FLOATS,
        )
        self.assertEqual(relative["K_float_hex"], "0x1.527ba6b515ca9p+0")

    def test_rp_only_productive_threshold_and_rw_cost_guard_pass(self) -> None:
        third = self.capsule["windows"]["third_block_24_31"]
        thresholds = third["thresholds"]
        checkpoint = self.capsule["sequence31_checkpoint"]
        self.assertEqual(
            thresholds,
            {
                "K_at_least_1_75": False,
                "RP_at_least_1_5": True,
                "RD_at_least_2": False,
                "RW_at_most_1_25": True,
            },
        )
        self.assertEqual(
            checkpoint["productive_evidence_thresholds_passed"],
            ["RP_at_least_1_5"],
        )
        self.assertTrue(checkpoint["load_sensitive_cost_guard_RW_at_most_1_25"])
        self.assertFalse(third["qualifies"])

    def test_checkpoint_is_descriptive_and_authorizes_nothing(self) -> None:
        checkpoint = self.capsule["sequence31_checkpoint"]
        boundary = self.capsule["claim_boundary"]
        self.assertEqual(
            checkpoint["routing_interpretation"],
            "DESCRIPTIVE_NOT_GREEN_YET_INCONCLUSIVE",
        )
        self.assertFalse(checkpoint["negative_routing_gate_authorized"])
        self.assertFalse(checkpoint["stop_authorized"])
        self.assertFalse(checkpoint["switch_authorized"])
        self.assertFalse(boundary["stop_or_switch_authorized"])
        self.assertTrue(boundary["checkpoint_is_descriptive_only"])

    def test_zero_call_and_exact_read_boundary(self) -> None:
        source = self.capsule["source"]
        boundary = self.capsule["claim_boundary"]
        self.assertFalse(source["full_live_file_size_or_sha256_recorded"])
        self.assertFalse(source["bytes_after_receipt31_read_hashed_or_interpreted"])
        self.assertTrue(source["later_appends_permitted"])
        self.assertEqual(boundary["scientific_calls"], 0)
        self.assertEqual(boundary["solver_calls"], 0)
        self.assertEqual(boundary["process_inspection_or_signals"], 0)
        self.assertEqual(boundary["commands_or_ACKs_read_or_written"], 0)
        self.assertEqual(boundary["selector_artifacts_read_or_written"], 0)
        self.assertEqual(boundary["live_bytes_read"], GEN.PREFIX_BYTES)
        self.assertEqual(boundary["live_bytes_beyond_receipt31_read"], 0)

    def test_immutable_checkpoint_matches_regeneration(self) -> None:
        if not GEN.RESULT.exists():
            self.skipTest("immutable checkpoint is written after pre-write gates")
        self.assertEqual(len(GEN.verify_result(self.capsule)), 64)


if __name__ == "__main__":
    unittest.main()
