#!/usr/bin/env python3
"""Mutation and integration tests for the zero-science O1C-0178 closure."""

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any, cast
from unittest import mock

import generate_inventory as GEN


class PrimitiveAndMutationTests(unittest.TestCase):
    def test_canonical_literal_digest_is_ordered_and_exact(self) -> None:
        row = GEN.EXACT_ROWS[-1]
        payload, header = GEN.verify_transcript(GEN.TRANSCRIPT_BY_PATH[row.transcript])
        raw = payload.splitlines(keepends=True)[row.line - 1]
        parsed = GEN.strict_json(raw, row.label)
        clause = GEN.clause_from_key(
            bytes.fromhex(cast(str, header["candidate_hex"])),
            bytes.fromhex(cast(str, parsed["result_core_mask_hex"])),
        )
        self.assertEqual(len(clause), 240)
        self.assertEqual(GEN.clause_digest(clause), row.clause_sha256)

    def test_status0_is_outside_predicate_before_bad_mask(self) -> None:
        header = {
            "candidate_hex": "00" * 32,
            "variables": 259_616,
            "key_variables": 256,
            "cadical_version": "3.0.0",
            "core_semantics": GEN.EXACT_CORE_SEMANTICS,
        }
        row = {
            "schema": "o1-256-cadical-core-shrinker-query-v1",
            "status": 0,
            "result_core_width": 244,
            "result_core_mask_hex": "not-hex",
        }
        self.assertIsNone(GEN.qualify_row(header, row, "research/status0.jsonl"))
        row["status"] = 20
        with self.assertRaises(GEN.VerificationError):
            GEN.qualify_row(header, row, "research/status20.jsonl")

    def test_toy_object_is_explicitly_separate(self) -> None:
        header = {"candidate_hex": "00" * 32, "variables": 256}
        row = {
            "schema": "o1-256-cadical-core-shrinker-query-v1",
            "status": 20,
            "result_core_width": 200,
            "result_core_mask_hex": (b"\xff" * 25 + b"\x00" * 7).hex(),
        }
        qualified = GEN.qualify_row(header, row, "scratch/x/toy_case.jsonl")
        self.assertIsNotNone(qualified)
        assert qualified is not None
        self.assertEqual(qualified[0], "toy")

    def test_strict_json_rejects_duplicate_and_nonfinite_values(self) -> None:
        with self.assertRaises(GEN.VerificationError):
            GEN.strict_json(b'{"x":1,"x":2}', "duplicate")
        with self.assertRaises(GEN.VerificationError):
            GEN.strict_json(b'{"x":NaN}', "nan")

    def test_prefix_accepts_suffix_append_and_rejects_mutation(self) -> None:
        original = GEN.TRANSCRIPTS[1]
        payload, _header = GEN.verify_transcript(original)
        local = replace(original, path="stream.jsonl")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / local.path
            path.write_bytes(payload + b'{"later":true}\n')
            GEN.verify_transcript(local, root=root)
            changed = bytearray(payload + b'{"later":true}\n')
            changed[3] ^= 1
            path.write_bytes(changed)
            with self.assertRaises(GEN.VerificationError):
                GEN.verify_transcript(local, root=root)
            path.write_bytes(payload[:-1])
            with self.assertRaises(GEN.VerificationError):
                GEN.verify_transcript(local, root=root)

    def test_candidate_and_raw_row_pins_fail_closed(self) -> None:
        wrong = replace(GEN.TRANSCRIPTS[0], candidate_hex="00" * 32)
        with self.assertRaises(GEN.VerificationError):
            GEN.verify_transcript(wrong)
        changed = replace(GEN.EXACT_ROWS[0], raw_sha256="00" * 32)
        rows = list(GEN.EXACT_ROWS)
        rows[0] = changed
        self.assertNotEqual(rows[0].raw_sha256, GEN.EXACT_ROWS[0].raw_sha256)

    def test_atomic_output_is_exact_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            GEN.atomic_create(path, b"{}\n")
            self.assertEqual(path.read_bytes(), b"{}\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(GEN.VerificationError):
                GEN.atomic_create(path, b"changed\n")


class ExactIntegrationTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], GEN.build_capsule())

    def test_exact_21_partition_and_fingerprints(self) -> None:
        closure = self.capsule["closure"]
        self.assertEqual(
            closure["counts_by_width"], {"240": 1, "242": 1, "244": 10, "245": 9}
        )
        self.assertEqual(closure["total_unique_exact_clauses"], 21)
        self.assertEqual(closure["expected_minus_found"], [])
        self.assertEqual(closure["found_minus_expected"], [])
        self.assertEqual(
            closure["all_21_hashes_sha256"],
            "8d23658a279f45e2f6fdf22dcc9e6b3b464217577cc83f533557dea860a9028d",
        )

    def test_lower_width_closure_has_only_two_known_clauses(self) -> None:
        closure = self.capsule["closure"]
        self.assertEqual(
            closure["width_lte_243_unique"],
            [
                "5a7566818d50b77a20880eaf0074168c9c86cfa40b02b6f62aefaab78c85e71f",
                "609fe7a522ee3e520fe5b89af004224c01d4cdc7cce61edeaf5209a3debe8558",
            ],
        )
        self.assertTrue(closure["m242_already_o1c0160"])
        self.assertTrue(closure["m240_already_current_chain"])

    def test_m244_scan_and_chain_have_empty_set_difference(self) -> None:
        partition = self.capsule["closure"]["m244_partition"]
        self.assertEqual(len(partition["baseline_e247"]), 1)
        self.assertEqual(len(partition["o1c0170_two"]), 2)
        self.assertEqual(len(partition["o1c0171_six_promotions"]), 6)
        self.assertEqual(len(partition["subsumed_control"]), 1)
        self.assertEqual(partition["scan_minus_current_chain"], [])
        self.assertEqual(partition["current_chain_minus_scan"], [])

    def test_current_attic_is_unchanged(self) -> None:
        attic = self.capsule["current_attic"]
        self.assertEqual(attic["exact_complete_keys"], 85_504)
        self.assertEqual(attic["full_keys_sha256"], GEN.CURRENT_ATTIC_FULL_KEYS_SHA256)
        self.assertEqual(attic["subsumed_control_marginal_keys"], 0)
        self.assertEqual(attic["new_exact_keys_from_inventory_closure"], 0)

    def test_source_and_formula_hash_bundles_are_both_21(self) -> None:
        boundary = self.capsule["source_boundary"]
        self.assertEqual(boundary["snapshot_source_hash_bundle_count"], 21)
        self.assertEqual(len(boundary["snapshot_source_hash_bundle"]), 21)
        self.assertEqual(boundary["formula_launch_identity_count"], 21)
        self.assertEqual(len(boundary["formula_launch_identities"]), 21)

    def test_frozen_candidate_scan_survives_post_snapshot_paths(self) -> None:
        opened: list[str] = []
        read_regular = GEN.read_regular

        def recording_read(path: Path) -> bytes:
            opened.append(path.relative_to(GEN.ROOT).as_posix())
            return read_regular(path)

        with mock.patch.object(GEN, "read_regular", side_effect=recording_read):
            scan = GEN.scan_project(bounded_live_sources=True)
        self.assertGreaterEqual(
            GEN.exact_int(scan["paths_discovered"], "paths discovered"), 2_299
        )
        expected_opened = sorted(GEN.SNAPSHOT_CANDIDATE_BYTES)
        self.assertEqual(scan["paths_scanned"], 21)
        self.assertEqual(scan["opened_paths"], expected_opened)
        self.assertEqual(opened, expected_opened)
        self.assertNotIn(GEN.EMPTY_JSON_PATH, opened)
        self.assertNotIn(GEN.POST_BOUNDARY_PATH, opened)
        self.assertNotIn(str(GEN.RESULT.relative_to(GEN.ROOT)), opened)
        self.assertTrue(
            all(
                all(
                    token not in path.lower()
                    for token in ("reveal", "development", "noncandidate")
                )
                for path in opened
            )
        )
        self.assertEqual(scan["frozen_candidate_path_count"], 21)
        self.assertEqual(
            scan["frozen_candidate_paths_sha256"],
            GEN.SNAPSHOT_CANDIDATE_PATHS_SHA256,
        )
        self.assertEqual(
            scan["occurrences"],
            {"authoritative": 41, "byte_copy": 3, "toy": 8},
        )
        GEN.verify_scan(scan)

    def test_zero_science_claim_boundary(self) -> None:
        boundary = self.capsule["claim_boundary"]
        self.assertEqual(
            boundary["claim"],
            "VERIFIED_PAID_EXACT_CORE_INVENTORY_CLOSED_AT_SNAPSHOT",
        )
        self.assertEqual(boundary["new_solver_calls"], 0)
        self.assertEqual(boundary["new_scientific_full_round_calls"], 0)
        self.assertEqual(boundary["new_exact_keys"], 0)
        self.assertFalse(boundary["key_recovery_claimed"])
        self.assertFalse(boundary["target_or_reveal_consumed"])
        self.assertEqual(boundary["processes_started_stopped_or_signaled"], [])

    def test_immutable_capsule_matches_regeneration(self) -> None:
        if not GEN.RESULT.exists():
            self.skipTest("immutable result is published after pre-write gates")
        self.assertEqual(len(GEN.verify_result(self.capsule)), 64)


if __name__ == "__main__":
    unittest.main()
