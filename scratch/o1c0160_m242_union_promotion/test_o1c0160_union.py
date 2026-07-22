#!/usr/bin/env python3
"""Regression tests for the zero-science O1C-0160 exact promotion."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

import generate_capsule as GEN


class PrimitiveTests(unittest.TestCase):
    def test_compiled_clause_membership(self) -> None:
        value = (-1, 2, -256)
        compiled = GEN.compile_clause(value)
        assignment = bytearray(32)
        assignment[0] |= 1
        assignment[31] |= 1 << 7
        self.assertTrue(GEN.falsifies_compiled(compiled, bytes(assignment)))
        assignment[0] |= 1 << 1
        self.assertFalse(GEN.falsifies_compiled(compiled, bytes(assignment)))

    def test_coordinate_mapping_is_total_and_distinct(self) -> None:
        anchor = bytes.fromhex(GEN.ANCHOR_HEX)
        low = GEN.key_for_ordinal(anchor, GEN.COORDINATE_UNION, 0)
        high = GEN.key_for_ordinal(
            anchor, GEN.COORDINATE_UNION, (1 << len(GEN.COORDINATE_UNION)) - 1
        )
        self.assertNotEqual(low, high)
        with self.assertRaises(GEN.VerificationError):
            GEN.key_for_ordinal(
                anchor, GEN.COORDINATE_UNION, 1 << len(GEN.COORDINATE_UNION)
            )

    def test_atomic_capsule_refuses_overwrite_and_is_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            GEN.atomic_create(path, b"{}\n")
            self.assertEqual(path.read_bytes(), b"{}\n")
            self.assertEqual(path.stat().st_mode & 0o222, 0)
            with self.assertRaises(GEN.VerificationError):
                GEN.atomic_create(path, b"changed\n")


class ExactIntegrationTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], GEN.build_capsule())

    def test_expected_exact_union_is_reproduced(self) -> None:
        union = self.capsule["exact_union"]
        self.assertEqual(union["enumerated_complete_keys"], 65_536)
        self.assertEqual(union["current_attic_keys"], 12_800)
        self.assertEqual(union["m242_clause_keys"], 16_384)
        self.assertEqual(union["current_m242_intersection_keys"], 10_240)
        self.assertEqual(union["marginal_new_keys"], 6_144)
        self.assertEqual(union["combined_exact_union_keys"], 18_944)

    def test_membership_fingerprints_are_fully_pinned(self) -> None:
        self.assertEqual(
            self.capsule["exact_union"]["membership_fingerprints"],
            GEN.EXPECTED_FINGERPRINTS,
        )

    def test_all_fourteen_sources_close_the_current_attic(self) -> None:
        rows = self.capsule["exact_union"]["per_clause_source_accounting"]
        self.assertEqual([row["label"] for row in rows], list(GEN.SOURCE_ORDER))
        self.assertEqual(len(rows), 14)
        self.assertEqual(rows[-1]["current_attic_union_after_source"], 12_800)
        self.assertEqual(
            sum(row["incremental_current_attic_keys"] for row in rows), 12_800
        )
        p159 = next(row for row in rows if row["label"] == "P159_Q126")
        self.assertEqual(p159["overlap_with_m242_keys"], 0)

    def test_paid_resident_provenance_is_exact(self) -> None:
        live = self.capsule["source_boundary"]["o1c0158_live"]
        self.assertEqual(live["attempt_count"], 17)
        self.assertEqual(live["prior_status0_attempts"], 16)
        self.assertEqual(live["terminal_status"], 20)
        self.assertEqual(live["cumulative_conflicts"], 67_132)
        self.assertEqual(live["terminal_raw_sha256"], GEN.O1C0158_TERMINAL_RAW_SHA256)

    def test_zero_science_boundary(self) -> None:
        boundary = self.capsule["boundaries"]
        self.assertEqual(boundary["scientific_full_round_calls"], 0)
        self.assertEqual(boundary["solver_calls"], 0)
        self.assertEqual(boundary["processes_started_stopped_or_signaled"], [])
        self.assertEqual(boundary["running_pids_or_logs_modified"], [])
        self.assertEqual(boundary["recovered_bits"], 0)
        self.assertEqual(boundary["recovered_keys"], 0)

    def test_immutable_capsule_matches_exact_regeneration(self) -> None:
        self.assertEqual(len(GEN.verify_result(self.capsule)), 64)


if __name__ == "__main__":
    unittest.main()
