#!/usr/bin/env python3
"""Regression tests for the fail-closed O1C-0170 exact promotion."""

from __future__ import annotations

import copy
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import generate_capsule as GEN


class PrimitiveTests(unittest.TestCase):
    def test_clause_membership_and_identity_round_trip(self) -> None:
        clause = (-1, 2, -256)
        compiled = GEN.compile_clause(clause)
        assignment = bytearray(32)
        assignment[0] |= 1
        assignment[31] |= 1 << 7
        self.assertEqual(
            int.from_bytes(assignment, "little") & compiled[0], compiled[1]
        )
        identity = GEN.clause_identity("toy", "test", clause)
        self.assertEqual(
            GEN.clause_from_key(
                cast(str, identity["candidate_hex"]), cast(str, identity["mask_hex"])
            ),
            clause,
        )

    def test_clause_rejects_boolean_literal(self) -> None:
        with self.assertRaises(GEN.VerificationError):
            GEN.clause_digest((True, 2))

    def test_strict_json_rejects_duplicate_key(self) -> None:
        with self.assertRaises(GEN.VerificationError):
            GEN.strict_json(b'{"a":1,"a":2}\n', "duplicate")

    def test_coordinate_mapping_is_total_and_distinct(self) -> None:
        anchor = bytes.fromhex(GEN.ANCHOR_HEX)
        low = GEN.key_for_ordinal(anchor, GEN.COORDINATE_UNION, 0)
        high = GEN.key_for_ordinal(
            anchor, GEN.COORDINATE_UNION, (1 << len(GEN.COORDINATE_UNION)) - 1
        )
        self.assertNotEqual(low, high)
        with self.assertRaises(GEN.VerificationError):
            GEN.key_for_ordinal(anchor, GEN.COORDINATE_UNION, 1 << 19)

    def test_sealed_bytes_rejects_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "source.json"
            path.write_bytes(b"{}\n")
            with self.assertRaises(GEN.VerificationError):
                GEN.sealed_bytes(path, "0" * 64, "mutated source")

    def test_atomic_capsule_refuses_overwrite_and_is_read_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            GEN.atomic_create(path, b"{}\n")
            self.assertEqual(path.read_bytes(), b"{}\n")
            self.assertEqual(path.stat().st_mode & 0o222, 0)
            with self.assertRaises(GEN.VerificationError):
                GEN.atomic_create(path, b"changed\n")


class NaturalArmProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.byte = GEN.load_arm_payloads(GEN.BYTE_SPEC)
        cls.p159 = GEN.load_arm_payloads(GEN.P159_SPEC)

    def test_both_sealed_terminal_arms_validate(self) -> None:
        byte_clause, byte_provenance = GEN.validate_arm_payloads(
            GEN.BYTE_SPEC, *self.byte
        )
        p159_clause, p159_provenance = GEN.validate_arm_payloads(
            GEN.P159_SPEC, *self.p159
        )
        self.assertEqual(GEN.clause_digest(byte_clause), GEN.BYTE_CLAUSE_SHA256)
        self.assertEqual(GEN.clause_digest(p159_clause), GEN.P159_CLAUSE_SHA256)
        self.assertEqual(
            byte_provenance["completion_kind"], "sealed_ensemble_completion"
        )
        self.assertEqual(
            p159_provenance["completion_kind"],
            "terminal_arm_result_plus_native_footer",
        )

    def test_result_schema_mutation_is_rejected(self) -> None:
        manifest, result, live, completion = self.byte
        mutated = copy.deepcopy(result)
        mutated["schema"] = "wrong"
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_arm_payloads(
                GEN.BYTE_SPEC, manifest, mutated, live, completion
            )

    def test_missing_live_row_is_rejected(self) -> None:
        manifest, result, live, completion = self.p159
        lines = live.splitlines(keepends=True)
        mutated_live = b"".join(lines[:100] + lines[101:])
        mutated_result = copy.deepcopy(result)
        cast(dict[str, Any], mutated_result["raw_jsonl"])["bytes"] = len(mutated_live)
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_arm_payloads(
                GEN.P159_SPEC, manifest, mutated_result, mutated_live, completion
            )

    def test_footer_counter_mutation_is_rejected(self) -> None:
        manifest, result, live, completion = self.byte
        mutated_live = live.replace(b'"query_count":495', b'"query_count":494')
        self.assertEqual(len(mutated_live), len(live))
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_arm_payloads(
                GEN.BYTE_SPEC, manifest, result, mutated_live, completion
            )

    def test_query_type_mutation_is_rejected(self) -> None:
        manifest, result, live, completion = self.byte
        mutated_live = live.replace(b'"query_ordinal":0', b'"query_ordinal":false', 1)
        mutated_result = copy.deepcopy(result)
        cast(dict[str, Any], mutated_result["raw_jsonl"])["bytes"] = len(mutated_live)
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_arm_payloads(
                GEN.BYTE_SPEC, manifest, mutated_result, mutated_live, completion
            )

    def test_clause_identity_mutation_is_rejected(self) -> None:
        manifest, result, live, completion = self.p159
        mutated_spec = replace(GEN.P159_SPEC, clause_sha256="0" * 64)
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_arm_payloads(mutated_spec, manifest, result, live, completion)

    def test_completion_result_hash_mutation_is_rejected(self) -> None:
        manifest, result, live, completion = self.byte
        self.assertIsNotNone(completion)
        mutated = copy.deepcopy(cast(dict[str, Any], completion))
        cast(dict[str, Any], mutated["arms"])["BYTE_FORWARD"]["result_sha256"] = (
            "0" * 64
        )
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_arm_payloads(GEN.BYTE_SPEC, manifest, result, live, mutated)


class BaselineProvenanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.result = GEN.sealed_json(
            GEN.O1C0161_RESULT, GEN.O1C0161_RESULT_SHA256, "O1C-0161 result"
        )
        cls.preflight = GEN.sealed_json(
            GEN.O1C0161_PREFLIGHT,
            GEN.O1C0161_PREFLIGHT_SHA256,
            "O1C-0161 preflight",
        )
        cls.live = GEN.sealed_bytes(
            GEN.O1C0161_LIVE, GEN.O1C0161_LIVE_SHA256, "O1C-0161 LIVE"
        )

    def test_o1c0161_full_trajectory_validates(self) -> None:
        clause, provenance = GEN.validate_o1c0161_live(
            self.result, self.preflight, self.live
        )
        self.assertEqual(GEN.clause_digest(clause), GEN.M240_CLAUSE_SHA256)
        self.assertEqual(provenance["prior_status0_attempts"], 106)
        self.assertEqual(provenance["terminal_status"], 20)

    def test_o1c0161_missing_receipt_is_rejected(self) -> None:
        lines = self.live.splitlines(keepends=True)
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_o1c0161_live(
                self.result, self.preflight, b"".join(lines[:50] + lines[51:])
            )

    def test_o1c0161_counter_mutation_is_rejected(self) -> None:
        mutated = self.live.replace(
            b'"cumulative_conflicts":4097', b'"cumulative_conflicts":4098', 1
        )
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_o1c0161_live(self.result, self.preflight, mutated)

    def test_o1c0161_result_count_mutation_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.result)
        cast(dict[str, Any], mutated["terminal_outcome"])["attempt_count"] = 106
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_o1c0161_live(mutated, self.preflight, self.live)


class ExactIntegrationTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], GEN.build_capsule())

    def test_expected_exact_union_is_reproduced(self) -> None:
        union = self.capsule["exact_union"]
        self.assertEqual(union["enumerated_complete_keys"], 524_288)
        self.assertEqual(union["baseline_keys"], 68_096)
        self.assertEqual(union["byte_forward_marginal_keys"], 1_536)
        self.assertEqual(union["p159_marginal_keys"], 2_048)
        self.assertEqual(union["promotion_pairwise_intersection_keys"], 0)
        self.assertEqual(union["combined_marginal_keys"], 3_584)
        self.assertEqual(union["combined_exact_union_keys"], 71_680)

    def test_all_membership_fingerprints_are_hard_gated(self) -> None:
        self.assertEqual(
            self.capsule["exact_union"]["membership_fingerprints"],
            GEN.EXPECTED_FINGERPRINTS,
        )

    def test_exact_clause_inventory_is_self_contained(self) -> None:
        inventory = self.capsule["exact_clause_inventory"]
        self.assertEqual(len(inventory), 18)
        self.assertEqual(len({row["clause_sha256"] for row in inventory}), 18)
        for row in inventory:
            clause = GEN.clause_from_key(row["candidate_hex"], row["mask_hex"])
            self.assertEqual(len(clause), row["width"])
            self.assertEqual(GEN.clause_digest(clause), row["clause_sha256"])

    def test_exact_count_mutation_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.capsule["exact_union"])
        mutated["combined_exact_union_keys"] = 71_679
        with self.assertRaises(GEN.ImplementationDefect):
            GEN.validate_exact_summary(mutated)

    def test_fingerprint_mutation_is_rejected(self) -> None:
        mutated = copy.deepcopy(self.capsule["exact_union"])
        mutated["membership_fingerprints"]["combined_full_keys_sha256"] = "0" * 64
        with self.assertRaises(GEN.ImplementationDefect):
            GEN.validate_exact_summary(mutated)

    def test_zero_science_boundary(self) -> None:
        boundary = self.capsule["boundaries"]
        self.assertEqual(boundary["new_scientific_full_round_calls"], 0)
        self.assertEqual(boundary["new_solver_calls"], 0)
        self.assertEqual(boundary["processes_started_stopped_or_signaled"], [])
        self.assertFalse(boundary["historical_reveal_read"])
        self.assertFalse(boundary["page_consumed"])

    def test_immutable_capsule_matches_exact_regeneration(self) -> None:
        self.assertEqual(len(GEN.verify_result(self.capsule)), 64)


if __name__ == "__main__":
    unittest.main()
