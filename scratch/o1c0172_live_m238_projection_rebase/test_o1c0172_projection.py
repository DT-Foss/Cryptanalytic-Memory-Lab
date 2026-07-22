#!/usr/bin/env python3
"""Focused regression and mutation tests for zero-science O1C-0172."""

from __future__ import annotations

import copy
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

import generate_capsule as GEN


class PrimitiveAndFailureTests(unittest.TestCase):
    def test_target_clause_identity_and_full_subcube(self) -> None:
        clause = GEN.clause_from_key(
            bytes.fromhex(GEN.CANDIDATE_HEX), bytes.fromhex(GEN.TARGET_MASK_HEX)
        )
        self.assertEqual(len(clause), 238)
        self.assertEqual(GEN.clause_digest(clause), GEN.TARGET_CLAUSE_SHA256)
        self.assertEqual(
            GEN.free_variables(clause),
            (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 25, 34, 110, 225, 235, 244, 246, 256),
        )
        complete = GEN.complete_key_set(clause)
        self.assertEqual(len(complete), GEN.TARGET_KEYS)
        self.assertEqual(
            GEN.full_key_fingerprint(complete), GEN.TARGET_FULL_KEYS_SHA256
        )

    def test_o1c0171_contract_mutation_fails_closed(self) -> None:
        capsule = GEN.load_o1c0171()
        changed = copy.deepcopy(capsule)
        changed["exact_union"]["combined_exact_union_keys"] = 85_503
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_o1c0171(changed)

    def test_o1c0166_query_mutation_fails_closed(self) -> None:
        preflight = GEN.strict_json(
            GEN.O1C0166_PREFLIGHT.read_bytes(), "test O1C-0166 preflight"
        )
        changed = copy.deepcopy(preflight)
        changed["scientific_payload"]["query"]["query_mask_hex"] = "00" * 32
        with self.assertRaises(GEN.VerificationError):
            GEN.validate_o1c0166(changed)

    def test_atomic_capsule_is_exact_0444_and_one_shot(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            GEN.atomic_create(path, b"{}\n")
            self.assertEqual(path.read_bytes(), b"{}\n")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
            with self.assertRaises(GEN.VerificationError):
                GEN.atomic_create(path, b"changed\n")


class ExactIntegrationTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], GEN.build_capsule())

    def test_all_24_current_clauses_are_reconstructed(self) -> None:
        current = self.capsule["current_o1c0171_attic"]
        inventory = current["exact_clause_inventory"]
        self.assertEqual(current["sealed_by"], "O1C-0171")
        self.assertEqual(current["exact_clause_count"], GEN.CURRENT_CLAUSES)
        self.assertEqual(len(inventory), GEN.CURRENT_CLAUSES)
        self.assertEqual(
            len({row["clause_sha256"] for row in inventory}), GEN.CURRENT_CLAUSES
        )
        self.assertEqual(current["complete_keys"], GEN.CURRENT_KEYS)
        self.assertEqual(
            current["full_keys_sha256"], GEN.CURRENT_FULL_KEYS_SHA256
        )

    def test_rebased_projection_matches_every_hard_gate(self) -> None:
        projection = self.capsule["post_terminal_conditional_exact_union_accounting"]
        self.assertEqual(
            projection["current_attic"]["complete_keys"], GEN.CURRENT_KEYS
        )
        self.assertEqual(
            projection["current_attic"]["full_keys_sha256"],
            GEN.CURRENT_FULL_KEYS_SHA256,
        )
        self.assertEqual(
            projection["unchanged_target_subcube"]["complete_keys"], GEN.TARGET_KEYS
        )
        self.assertEqual(
            projection["intersection"],
            {
                "complete_keys": GEN.OVERLAP_KEYS,
                "full_keys_sha256": GEN.OVERLAP_FULL_KEYS_SHA256,
            },
        )
        self.assertEqual(
            projection["target_marginal_if_proven"],
            {
                "complete_keys": GEN.MARGINAL_KEYS,
                "full_keys_sha256": GEN.MARGINAL_FULL_KEYS_SHA256,
            },
        )
        self.assertEqual(
            projection["projected_union_if_proven"],
            {
                "complete_keys": GEN.PROJECTED_UNION_KEYS,
                "full_keys_sha256": GEN.PROJECTED_UNION_FULL_KEYS_SHA256,
            },
        )
        self.assertFalse(projection["external_solver_used"])

    def test_o1c0171_and_o1c0166_immutable_identities_are_pinned(self) -> None:
        source = self.capsule["source_boundary"]
        self.assertEqual(
            source["o1c0171_capsule"]["sha256"], GEN.O1C0171_CAPSULE_SHA256
        )
        self.assertEqual(
            source["o1c0171_generator"]["sha256"], GEN.O1C0171_GENERATOR_SHA256
        )
        self.assertEqual(
            source["o1c0171_capsule"]["source_commit"],
            GEN.O1C0171_SOURCE_COMMIT,
        )
        self.assertEqual(
            source["o1c0166_immutable_preflight"]["sha256"],
            GEN.O1C0166_PREFLIGHT_SHA256,
        )
        self.assertEqual(
            source["o1c0166_immutable_preflight"]["scientific_payload_sha256"],
            GEN.O1C0166_PAYLOAD_SHA256,
        )

    def test_launch_projection_is_preserved_not_reinterpreted(self) -> None:
        old = self.capsule["launch_time_projection_artifact"]
        contract = self.capsule["supersession_contract"]
        target = self.capsule["unchanged_o1c0166_scientific_target"]
        self.assertEqual(old["launch_time_attic_complete_keys"], GEN.OLD_ATTIC_KEYS)
        self.assertEqual(
            old["launch_time_projected_union_complete_keys"],
            GEN.OLD_PROJECTED_UNION_KEYS,
        )
        self.assertIn("launch-time 68,096/264,704", contract["does_not_supersede"][0])
        self.assertFalse(target["scientific_target_changed_by_o1c0172"])
        self.assertFalse(target["target_clause_exactness_claimed_by_o1c0172"])

    def test_zero_science_and_live_isolation_boundary(self) -> None:
        source = self.capsule["source_boundary"]
        boundary = self.capsule["boundaries"]
        self.assertTrue(source["only_immutable_files_read"])
        self.assertEqual(source["live_o1c0166_mutable_outputs_read"], [])
        self.assertEqual(boundary["new_scientific_full_round_calls"], 0)
        self.assertEqual(boundary["new_solver_calls"], 0)
        self.assertEqual(boundary["processes_started_stopped_or_signaled"], [])
        self.assertEqual(boundary["live_mutable_outputs_read_or_modified"], [])
        self.assertFalse(boundary["key_recovery_claimed"])
        self.assertFalse(boundary["new_exact_clause_claimed"])

    def test_immutable_capsule_matches_exact_regeneration(self) -> None:
        if not GEN.RESULT.exists():
            self.skipTest("immutable capsule is written after pre-write gates")
        self.assertEqual(len(GEN.verify_result(self.capsule)), 64)


if __name__ == "__main__":
    unittest.main()
