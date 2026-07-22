#!/usr/bin/env python3
"""Regression and mutation tests for zero-science O1C-0171."""

from __future__ import annotations

import copy
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import generate_capsule as GEN


class PrimitiveAndMutationTests(unittest.TestCase):
    def test_clause_and_complete_key_enumeration(self) -> None:
        spec = GEN.PAID_ROWS[0]
        value = GEN.clause_from_key(
            bytes.fromhex(spec.candidate_hex), bytes.fromhex(spec.query_mask_hex)
        )
        self.assertEqual(len(value), 244)
        self.assertEqual(GEN.clause_digest(value), spec.clause_sha256)
        members = GEN.complete_key_set(value)
        self.assertEqual(len(members), 4_096)
        self.assertEqual(
            GEN.full_key_fingerprint(members), spec.expected_member_full_keys_sha256
        )

    def test_live_prefix_accepts_append_but_rejects_prefix_mutation(self) -> None:
        header = b'{"header":1}\n'
        row = b'{"row":2}\n'
        prefix = header + row
        spec = replace(
            GEN.PAID_ROWS[0],
            paid_line=2,
            prefix_bytes=len(prefix),
            prefix_sha256=GEN.digest(prefix),
            header_bytes=len(header),
            header_sha256=GEN.digest(header),
            row_bytes=len(row),
            row_sha256=GEN.digest(row),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            path.write_bytes(prefix + b'{"later":3}\n')
            parsed_header, parsed_row, proof = GEN.verify_pinned_prefix(path, spec)
            self.assertEqual(parsed_header, {"header": 1})
            self.assertEqual(parsed_row, {"row": 2})
            self.assertTrue(proof["later_appends_permitted"])
            changed = bytearray(prefix + b'{"later":3}\n')
            changed[2] ^= 1
            path.write_bytes(changed)
            with self.assertRaises(GEN.VerificationError):
                GEN.verify_pinned_prefix(path, spec)
            path.write_bytes(prefix[:-1])
            with self.assertRaises(GEN.VerificationError):
                GEN.verify_pinned_prefix(path, spec)

    def test_paid_row_mutations_fail_closed(self) -> None:
        spec = GEN.PAID_ROWS[0]
        header, row, _ = GEN.verify_pinned_prefix(GEN.RESEARCH / spec.transcript, spec)
        bad_status = copy.deepcopy(row)
        bad_status["status"] = 0
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_header_and_row(spec, header, bad_status)
        bad_mask = copy.deepcopy(row)
        bad_mask["result_core_mask_hex"] = "00" * 32
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_header_and_row(spec, header, bad_mask)
        bad_candidate = copy.deepcopy(header)
        bad_candidate["candidate_hex"] = "00" * 32
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_header_and_row(spec, bad_candidate, row)

    def test_atomic_capsule_is_read_only_and_no_replace(self) -> None:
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

    def test_o1c0170_baseline_is_explicitly_reconstructed(self) -> None:
        attic = self.capsule["attic_before"]
        exact = self.capsule["exact_union"]
        self.assertEqual(attic["sealed_by"], "O1C-0170")
        self.assertEqual(attic["exact_clause_count"], 18)
        self.assertEqual(exact["baseline_exact_clause_count"], 18)
        self.assertEqual(exact["baseline_complete_keys"], 71_680)
        self.assertEqual(
            exact["baseline_full_keys_sha256"], GEN.BASELINE_FULL_KEYS_SHA256
        )

    def test_six_promotions_reproduce_all_hard_gates(self) -> None:
        exact = self.capsule["exact_union"]
        rows = exact["sequential_promotions"]
        self.assertEqual(
            [row["incremental_marginal_new_keys"] for row in rows],
            [3_072, 3_072, 1_536, 2_048, 2_048, 2_048],
        )
        self.assertEqual(
            [row["combined_union_keys_after_promotion"] for row in rows],
            [74_752, 77_824, 79_360, 81_408, 83_456, 85_504],
        )
        self.assertEqual(exact["total_promoted_marginal_keys"], 13_824)
        self.assertEqual(exact["combined_exact_union_keys"], 85_504)
        self.assertEqual(
            exact["combined_full_keys_sha256"], GEN.FINAL_FULL_KEYS_SHA256
        )

    def test_adaptive_m244_is_exact_and_fully_subsumed(self) -> None:
        control = self.capsule["exact_union"]["subsumed_exact_control"]
        self.assertEqual(control["clause_sha256"], GEN.SUBSUMED_CONTROL.clause_sha256)
        self.assertEqual(control["complete_key_coverage"], 4_096)
        self.assertEqual(control["overlap_with_final_union"], 4_096)
        self.assertEqual(control["marginal_new_keys"], 0)
        self.assertFalse(control["counted_as_positive_promotion"])

    def test_all_live_sources_pin_prefix_header_and_paid_row(self) -> None:
        sources = self.capsule["source_boundary"]
        rows = sources["paid_live_prefixes"]
        self.assertEqual(len(rows), 6)
        for row, spec in zip(rows, GEN.PAID_ROWS, strict=True):
            self.assertEqual(row["prefix_sha256"], spec.prefix_sha256)
            self.assertEqual(row["paid_row_raw_sha256"], spec.row_sha256)
            self.assertTrue(row["later_appends_permitted"])
            self.assertFalse(row["prefix_mutation_permitted"])

    def test_launch_formula_and_executable_identities_are_pinned(self) -> None:
        identities = self.capsule["source_boundary"][
            "sealed_formula_launch_identities"
        ]
        self.assertEqual(set(identities), set(GEN.IDENTITY_FILES))
        self.assertEqual(
            identities[
                "scratch/o1c0127_dual_order_width246/full256-eight-block-a518b-k44.cnf"
            ]["sha256"],
            GEN.CNF_SHA256,
        )
        self.assertEqual(
            identities[
                "scratch/o1c0132_live_adaptive_core/cadical-live-adaptive-core-shrinker"
            ]["sha256"],
            "a9ee656ca02314f166fd3d4d87289bc025a6011fd756ff453a23093dbb6f0ade",
        )

    def test_zero_science_boundary(self) -> None:
        boundary = self.capsule["boundaries"]
        self.assertEqual(boundary["new_scientific_full_round_calls"], 0)
        self.assertEqual(boundary["new_solver_calls"], 0)
        self.assertEqual(boundary["processes_started_stopped_or_signaled"], [])
        self.assertEqual(boundary["running_pids_or_logs_modified"], [])
        self.assertFalse(boundary["target_or_reveal_consumed"])
        self.assertFalse(boundary["page_consumed"])

    def test_immutable_capsule_matches_exact_regeneration(self) -> None:
        if not GEN.RESULT.exists():
            self.skipTest("immutable capsule is written after pre-write gates")
        self.assertEqual(len(GEN.verify_result(self.capsule)), 64)


if __name__ == "__main__":
    unittest.main()
