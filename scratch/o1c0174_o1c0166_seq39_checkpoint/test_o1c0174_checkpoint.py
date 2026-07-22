#!/usr/bin/env python3
"""Focused zero-call tests for the O1C-0174 sequence-39 checkpoint."""

from __future__ import annotations

import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

import generate_checkpoint as GEN


class PrefixTests(unittest.TestCase):
    snapshot: GEN.PrefixSnapshot

    @classmethod
    def setUpClass(cls) -> None:
        cls.snapshot = GEN.read_exact_prefix()

    def test_exact_contiguous_status0_prefix(self) -> None:
        self.assertEqual(len(self.snapshot.raw), GEN.PREFIX_BYTES)
        self.assertEqual(GEN.sha256_bytes(self.snapshot.raw), GEN.PREFIX_SHA256)
        self.assertEqual(len(self.snapshot.lines), 41)
        self.assertEqual(len(self.snapshot.receipts), 40)
        self.assertEqual(
            [row["command_sequence"] for row in self.snapshot.receipts],
            list(range(40)),
        )
        self.assertEqual({row["status"] for row in self.snapshot.receipts}, {0})

    def test_later_appends_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            path.write_bytes(self.snapshot.raw + b'{"later":"ignored"}\n')
            self.assertEqual(GEN.read_exact_prefix(path).raw, self.snapshot.raw)
            path.write_bytes(self.snapshot.raw + b"incomplete arbitrary later append")
            self.assertEqual(GEN.read_exact_prefix(path).raw, self.snapshot.raw)

    def test_prefix_mutation_and_truncation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            changed = bytearray(self.snapshot.raw)
            changed[GEN.THROUGH_31_BYTES + 50] ^= 1
            path.write_bytes(changed)
            with self.assertRaises(GEN.CheckpointError):
                GEN.read_exact_prefix(path)
            path.write_bytes(self.snapshot.raw[:-1])
            with self.assertRaises(GEN.CheckpointError):
                GEN.read_exact_prefix(path)

    def test_atomic_publication_is_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "checkpoint.json"
            GEN.atomic_create(path, b"{}\n")
            self.assertEqual(path.read_bytes(), b"{}\n")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
            with self.assertRaises(GEN.CheckpointError):
                GEN.atomic_create(path, b"changed\n")


class CapsuleTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], GEN.build_capsule())

    def test_committed_o1c0173_is_exactly_pinned_and_reused(self) -> None:
        shared = self.capsule["pinned_shared_implementation"]
        self.assertEqual(shared["o1c0173_capsule_sha256"], GEN.O1C0173_CAPSULE_SHA256)
        self.assertEqual(
            shared["o1c0173_generator_sha256"], GEN.O1C0173_GENERATOR_SHA256
        )
        self.assertEqual(shared["o1c0173_source_commit"], GEN.O1C0173_SOURCE_COMMIT)
        self.assertTrue(shared["shared_protocol_and_score_logic_reused"])
        self.assertIn("no import cache or bytecode", shared["load_method"])

    def test_block32_39_exact_score(self) -> None:
        fourth = self.capsule["windows"]["fourth_block_32_39"]
        relative = fourth["relative"]
        self.assertEqual(relative["RP"]["fraction"], str(GEN.EXPECTED_FOURTH_RP))
        self.assertEqual(relative["RD"]["fraction"], str(GEN.EXPECTED_FOURTH_RD))
        self.assertEqual(relative["RW"]["fraction"], str(GEN.EXPECTED_FOURTH_RW))
        self.assertEqual(
            relative["K_squared"]["fraction"], str(GEN.EXPECTED_FOURTH_K_SQUARED)
        )
        self.assertEqual(
            (
                relative["RP"]["decimal"],
                relative["RD"]["decimal"],
                relative["RW"]["decimal"],
                relative["K"],
            ),
            GEN.EXPECTED_FOURTH_FLOATS,
        )
        self.assertFalse(fourth["qualifies"])
        self.assertEqual(
            fourth["thresholds"],
            {
                "K_at_least_1_75": False,
                "RP_at_least_1_5": True,
                "RD_at_least_2": False,
                "RW_at_most_1_25": True,
            },
        )

    def test_monotone_disjoint_path_and_two_rp_rw_blocks(self) -> None:
        trajectory = self.capsule["trajectory"]
        self.assertEqual(tuple(trajectory["disjoint_K"]), GEN.EXPECTED_DISJOINT_K_PATH)
        self.assertTrue(trajectory["strictly_monotone_increasing"])
        self.assertEqual(
            trajectory["two_consecutive_RP_passing_good_RW_blocks"],
            ["24-31", "32-39"],
        )

    def test_same_horizon_comparator_exact_values_and_prefixes(self) -> None:
        comparator = self.capsule["same_horizon_comparator_32_39"]
        metrics = comparator["metrics"]
        self.assertEqual(
            metrics["successful_O1C0161"],
            {
                "K": 1.7060944631475101,
                "RP": 1.5538018998326188,
                "RD": 1.8733136556829724,
                "RW": 0.9694989539742307,
            },
        )
        self.assertEqual(
            metrics["terminal_negative_O1C0162"],
            {
                "K": 1.1242367575657541,
                "RP": 1.2542877148847877,
                "RD": 1.2138294393704427,
                "RW": 1.0975381795574166,
            },
        )
        self.assertEqual(
            metrics["live_candidate_O1C0166"],
            {
                "K": 1.474080827214843,
                "RP": 1.5220651446680435,
                "RD": 1.427609253634344,
                "RW": 0.7221161091817897,
            },
        )
        prefixes = comparator["source_prefixes"]
        self.assertEqual(
            prefixes["successful_O1C0161"]["header_and_receipts_0_39"]["sha256"],
            GEN.O1C0161_SPEC.prefix_sha256,
        )
        self.assertEqual(
            prefixes["terminal_negative_O1C0162"]["header_and_receipts_0_39"]["sha256"],
            GEN.O1C0162_SPEC.prefix_sha256,
        )

    def test_comparator_is_descriptive_only(self) -> None:
        comparator = self.capsule["same_horizon_comparator_32_39"]
        ordering = comparator["descriptive_ordering"]
        boundary = comparator["claim_boundary"]
        self.assertTrue(ordering["O1C0166_K_lies_strictly_between_references"])
        self.assertTrue(ordering["RD_is_main_remaining_component_gap"])
        self.assertTrue(boundary["descriptive_only"])
        self.assertFalse(boundary["prediction_claimed"])
        self.assertFalse(boundary["causal_guarantee_claimed"])
        self.assertFalse(boundary["routing_action_authorized"])

    def test_checkpoint_authorizes_no_action_or_claim(self) -> None:
        checkpoint = self.capsule["sequence39_checkpoint"]
        boundary = self.capsule["claim_boundary"]
        self.assertFalse(checkpoint["negative_routing_gate_authorized"])
        self.assertFalse(checkpoint["stop_authorized"])
        self.assertFalse(checkpoint["switch_authorized"])
        self.assertFalse(checkpoint["causal_claim_authorized"])
        self.assertFalse(checkpoint["predictive_claim_authorized"])
        self.assertEqual(boundary["scientific_calls"], 0)
        self.assertEqual(boundary["solver_calls"], 0)
        self.assertEqual(boundary["process_inspection_or_signals"], 0)
        self.assertEqual(boundary["live_bytes_beyond_receipt39_read"], 0)
        self.assertEqual(boundary["archived_reference_bytes_beyond_receipt39_read"], 0)
        self.assertFalse(boundary["stop_or_switch_authorized"])

    def test_immutable_checkpoint_matches_regeneration(self) -> None:
        if not GEN.RESULT.exists():
            self.skipTest("immutable checkpoint is written after pre-write gates")
        self.assertEqual(len(GEN.verify_result(self.capsule)), 64)


if __name__ == "__main__":
    unittest.main()
