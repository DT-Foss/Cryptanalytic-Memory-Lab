#!/usr/bin/env python3
"""Regression tests for the zero-science O1C-0159 union promotion."""

from __future__ import annotations

import copy
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

import generate_capsule as GEN


class PrimitiveTests(unittest.TestCase):
    def test_clause_round_trip_and_membership(self) -> None:
        key = bytes.fromhex(GEN.ANCHOR_HEX)
        value = GEN.clause(key, GEN.mask_from_free(GEN.M245_FREE))
        self.assertEqual(len(value), 245)
        self.assertEqual(GEN.free_variables(value), GEN.M245_FREE)
        self.assertTrue(GEN.falsifies(value, key))
        flipped = bytearray(key)
        flipped[(34 - 1) // 8] ^= 1 << ((34 - 1) % 8)
        self.assertFalse(GEN.falsifies(value, bytes(flipped)))

    def test_coordinate_key_mapping_is_total_and_distinct(self) -> None:
        anchor = bytes.fromhex(GEN.ANCHOR_HEX)
        low = GEN.key_for_ordinal(anchor, GEN.COORDINATE_UNION, 0)
        high = GEN.key_for_ordinal(
            anchor,
            GEN.COORDINATE_UNION,
            (1 << len(GEN.COORDINATE_UNION)) - 1,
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

    def test_paid_row_semantics_reject_status_downgrade(self) -> None:
        spec = GEN.PAID_ROWS[0]
        header, _ = GEN.sealed_line(
            GEN.RESEARCH / spec.transcript,
            1,
            spec.header_sha256,
            spec.header_bytes,
            "test header",
        )
        _, _, row = GEN.verify_paid_row(spec)
        changed = copy.deepcopy(row)
        changed["status"] = 0
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_paid_row_fields(spec, header, changed)


class ExactIntegrationTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], GEN.build_capsule())

    def test_expected_exact_union_is_reproduced(self) -> None:
        union = self.capsule["exact_union"]
        self.assertEqual(union["enumerated_complete_keys"], 65_536)
        self.assertEqual(union["baseline_attic_keys"], 5120)
        self.assertEqual(union["promoted_clause_union_keys"], 10_240)
        self.assertEqual(union["baseline_promoted_overlap_keys"], 2560)
        self.assertEqual(union["marginal_new_keys"], 7680)
        self.assertEqual(union["combined_exact_union_keys"], 12_800)

    def test_five_clauses_are_unique_and_pairwise_disjoint(self) -> None:
        promotion = self.capsule["promotion"]
        self.assertEqual(promotion["unique_exact_clauses"], 5)
        self.assertEqual(len(set(promotion["clause_sha256s"].values())), 5)
        pairs = self.capsule["exact_union"]["promoted_pairwise_intersections"]
        self.assertEqual(len(pairs), 10)
        self.assertTrue(all(item["intersection_complete_keys"] == 0 for item in pairs))

    def test_per_clause_coverage_overlap_and_marginal(self) -> None:
        rows = self.capsule["exact_union"]["per_clause"]
        self.assertEqual(len(rows), 5)
        self.assertEqual(
            [row["combined_union_keys_after_promotion"] for row in rows],
            [6656, 8192, 9728, 11_264, 12_800],
        )
        for row in rows:
            self.assertEqual(row["complete_key_coverage"], 2048)
            self.assertEqual(row["overlap_with_baseline_attic"], 512)
            self.assertEqual(row["incremental_marginal_new_keys"], 1536)

    def test_q125_is_provenance_and_not_double_counted(self) -> None:
        source = self.capsule["source_boundary"]
        refeed = source["zero_conflict_refeed_provenance"]
        self.assertEqual(source["paid_promoting_rows"], 5)
        self.assertEqual(source["additional_provenance_rows_not_double_counted"], 1)
        self.assertEqual(refeed["delta_conflicts"], 0)
        self.assertFalse(refeed["counted_as_additional_clause"])
        self.assertFalse(self.capsule["promotion"]["q125_refeed_counted_as_new_clause"])

    def test_zero_science_boundary(self) -> None:
        boundary = self.capsule["boundaries"]
        self.assertEqual(boundary["scientific_full_round_calls"], 0)
        self.assertEqual(boundary["solver_calls"], 0)
        self.assertEqual(boundary["processes_started_stopped_or_signaled"], [])
        self.assertEqual(boundary["running_pids_or_logs_modified"], [])
        self.assertEqual(boundary["recovered_bits"], 0)
        self.assertEqual(boundary["recovered_keys"], 0)

    def test_full_key_and_ordinal_fingerprints_are_pinned(self) -> None:
        fingerprints = self.capsule["exact_union"]["membership_fingerprints"]
        self.assertEqual(
            fingerprints["combined_ordinals_sha256"],
            GEN.EXPECTED_FINGERPRINTS["combined_ordinals"],
        )
        self.assertEqual(
            fingerprints["combined_full_keys_sha256"],
            GEN.EXPECTED_FINGERPRINTS["combined_full_keys"],
        )

    def test_immutable_capsule_matches_exact_regeneration(self) -> None:
        self.assertEqual(len(GEN.verify_result(self.capsule)), 64)


if __name__ == "__main__":
    unittest.main()
