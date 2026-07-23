from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast
from unittest import mock

import generate_checkpoint as g


class CapsuleTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_exact_source_prefixes_and_nested_r95(self) -> None:
        prefixes = self.capsule["source"]["prefixes"]
        self.assertEqual(
            prefixes["header_and_receipts_0_111"],
            {"bytes": 176183, "line_count": 113, "sha256": g.PREFIX_SHA256},
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_95_nested_O1C0177"],
            {
                "bytes": 151135,
                "line_count": 97,
                "sha256": g.THROUGH_95_SHA256,
            },
        )
        for start in (96, 104):
            block = prefixes[f"block_{start}_{start + 7}"]
            self.assertEqual(block["line_count"], 8)
            self.assertEqual((block["bytes"], block["sha256"]), g.BLOCK_PINS[start])

    def test_receipts_ACKs_checkpoint_and_PID_are_contiguous(self) -> None:
        boundary = self.capsule["receipt_boundary"]
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(boundary["validated_status0_receipts"], 112)
        self.assertEqual(boundary["status_trajectory"], "112 x status0")
        self.assertTrue(boundary["receipt111_ACKed_and_ingested"])
        self.assertTrue(boundary["native_pid_unchanged"])
        self.assertEqual(
            provenance["ACK_headerless_prefix_0_111"],
            {
                "bytes": 71684,
                "line_count": 112,
                "sha256": g.ACK_PREFIX_SHA256,
            },
        )
        self.assertTrue(provenance["all_receipt_ingested"])
        self.assertEqual(
            provenance["checkpoint_validated_at_least_through_sequence"], 111
        )
        self.assertEqual(
            provenance["checkpoint_projection_0_111_sha256"],
            g.CHECKPOINT_PROJECTION_SHA256,
        )
        self.assertEqual(provenance["native_pid"], g.NATIVE_PID)
        self.assertTrue(provenance["same_solver_instance_through_sequence111"])

    def test_candidate_fraction_metrics_and_guards_are_exact(self) -> None:
        expected = {
            "block_96_103": (
                "774543563/581435566",
                "525086535680/255740152137",
                "12564780668086171948946115439599/31843592926544811102606439802824",
                "203351198114456913920/74348210053351352271",
                1.653819503041648,
                {
                    "K_at_least_1_75": False,
                    "RP_at_least_1_5": False,
                    "RD_at_least_2": True,
                    "RW_at_most_1_25": True,
                },
            ),
            "block_104_111": (
                "832451903/581435566",
                "525086535680/239610427017",
                "45236706527272284049832223441132/117525201053367789537527003596355",
                "12856155466661570560/4097588948592090783",
                1.7712969013969997,
                {
                    "K_at_least_1_75": True,
                    "RP_at_least_1_5": False,
                    "RD_at_least_2": True,
                    "RW_at_most_1_25": True,
                },
            ),
        }
        for name, (rp, rd, rw, k_squared, k_value, guards) in expected.items():
            window = self.capsule["windows"][name]
            relative = window["relative"]
            self.assertEqual(relative["RP"]["fraction"], rp)
            self.assertEqual(relative["RD"]["fraction"], rd)
            self.assertEqual(relative["RW"]["fraction"], rw)
            self.assertEqual(relative["K_squared"]["fraction"], k_squared)
            self.assertEqual(relative["K"], k_value)
            self.assertEqual(window["thresholds"], guards)
            self.assertEqual(window["routing_state"], "NOT_GREEN")
            self.assertFalse(window["qualifies"])

    def test_exact_new_K_maximum_event(self) -> None:
        event = self.capsule["classification_event"]
        trajectory = self.capsule["trajectory"]
        self.assertEqual(event["trigger"], "PREDEFINED_NEW_K_MAXIMUM_EVENT")
        self.assertTrue(event["new_K_maximum_above_1_7499074456632_observed"])
        self.assertFalse(event["first_GREEN_observed"])
        self.assertFalse(event["fallback_r127_observed"])
        self.assertEqual(trajectory["prior_K_maximum"], g.PRIOR_K_MAXIMUM)
        self.assertEqual(trajectory["new_K_maximum"], g.NEW_K_MAXIMUM)
        self.assertEqual(
            trajectory["prior_K_maximum_squared"]["fraction"],
            "72846312215996126045/23789067182657418241",
        )
        self.assertEqual(
            trajectory["new_K_maximum_squared"]["fraction"],
            "12856155466661570560/4097588948592090783",
        )
        self.assertEqual(
            trajectory["K_squared_improvement_over_prior_maximum"]["fraction"],
            "18473817678546508508255725/245282006367427390229733423",
        )
        self.assertTrue(trajectory["new_K_maximum_observed"])
        self.assertTrue(trajectory["block_104_111_is_NOT_GREEN_solely_due_to_RP"])

    def test_reference_coverage_stops_O1C0161_at_terminal(self) -> None:
        comparator = self.capsule["same_horizon_comparator"]
        coverage = comparator["coverage"]
        self.assertEqual(
            coverage["104..111"]["O1C0161"],
            "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
        )
        self.assertEqual(
            coverage["104..111"]["O1C0161_available_receipts"], [104, 105, 106]
        )
        self.assertFalse(coverage["104..111"]["O1C0161_score_fabricated"])
        self.assertNotIn("successful_O1C0161", comparator["metrics"]["104..111"])
        self.assertIn("successful_O1C0161", comparator["metrics"]["96..103"])
        terminal = comparator["sources"]["successful_O1C0161_complete_terminal_trace"][
            "terminal_receipt_106"
        ]
        self.assertEqual(terminal["status"], 20)
        self.assertEqual(terminal["result_core_width"], 240)

    def test_same_horizon_orderings_are_descriptive(self) -> None:
        ordering = self.capsule["same_horizon_comparator"]["ordering"]
        self.assertTrue(ordering["r103_candidate_between_references_on_K_RP"])
        self.assertTrue(ordering["r103_candidate_RD_below_both_references"])
        self.assertTrue(ordering["r111_candidate_above_O1C0162_on_K_RP"])
        self.assertTrue(ordering["r111_candidate_below_O1C0162_on_RD_RW"])
        self.assertTrue(
            ordering["O1C0161_r111_comparison_omitted_due_to_r106_terminal"]
        )

    def test_next_sparse_observation_is_r127_or_event(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 127)
        self.assertEqual(
            policy["seal_on"],
            [
                "natural nonzero/terminal status or public SAT model",
                "first GREEN disjoint block",
                "new K maximum above 1.7712969013969997",
                "fixed fallback sequence 127",
            ],
        )
        self.assertTrue(policy["no_background_process_created"])
        self.assertFalse(policy["PID_or_process_state_changed"])

    def test_zero_science_and_no_action_or_recovery_claim(self) -> None:
        claims = self.capsule["claim_boundary"]
        decision = self.capsule["decision"]
        self.assertEqual(claims["scientific_calls"], 0)
        self.assertEqual(claims["solver_calls"], 0)
        self.assertEqual(claims["live_bytes_beyond_receipt111_read"], 0)
        self.assertTrue(claims["classification_is_fixed_r111_descriptive_only"])
        self.assertFalse(claims["predictive_validity_claimed"])
        self.assertFalse(claims["causal_proof_claimed"])
        self.assertFalse(claims["key_or_bit_recovery_claimed"])
        self.assertFalse(claims["recovery_claimed"])
        self.assertFalse(decision["stop_authorized"])
        self.assertFalse(decision["switch_authorized"])
        self.assertFalse(decision["process_action_authorized"])

    def test_committed_o1c0177_is_pinned(self) -> None:
        pins = self.capsule["pinned_O1C0177"]
        self.assertEqual(pins["source_commit"], g.O1C0177_SOURCE_COMMIT)
        self.assertEqual(pins["capsule_sha256"], g.O1C0177_CAPSULE_SHA256)
        self.assertEqual(pins["generator_sha256"], g.O1C0177_GENERATOR_SHA256)
        self.assertEqual(pins["capsule_git_blob_oid"], g.O1C0177_CAPSULE_GIT_BLOB)
        self.assertEqual(pins["generator_git_blob_oid"], g.O1C0177_GENERATOR_GIT_BLOB)
        self.assertEqual(pins["nested_r95_prefix_sha256"], g.THROUGH_95_SHA256)

    def test_sealed_capsule_matches_regeneration(self) -> None:
        digest = g.verify_result(self.capsule)
        actual = g.regular_bytes(g.RESULT, "test result", require_0444=True)
        self.assertEqual(digest, g.sha256_bytes(actual))
        self.assertEqual(stat.S_IMODE(g.RESULT.stat().st_mode), 0o444)


class FailClosedTests(unittest.TestCase):
    base: Any
    analyzer: Any
    snapshot: Any
    raw: bytes
    ack_raw: bytes
    ack_objects: tuple[dict[str, Any], ...]

    @classmethod
    def setUpClass(cls) -> None:
        _, _, cls.base, cls.analyzer = g.load_o1c0177()
        cls.raw = g.pread_exact(g.LIVE, g.PREFIX_BYTES, "test candidate prefix")
        cls.snapshot = g.read_candidate(cls.base, cls.analyzer)
        ack_raw, ack_objects = g.read_ack_prefix(cls.snapshot)
        cls.ack_raw = ack_raw
        cls.ack_objects = cast(tuple[dict[str, Any], ...], ack_objects)

    def test_candidate_uses_one_bounded_pread(self) -> None:
        real_pread = os.pread
        with mock.patch.object(g.os, "pread", wraps=real_pread) as observed:
            snapshot = g.read_candidate(self.base, self.analyzer)
        self.assertEqual(snapshot.raw, self.raw)
        self.assertEqual(observed.call_count, 1)
        self.assertEqual(observed.call_args.args[1:], (g.PREFIX_BYTES, 0))

    def test_later_live_and_ACK_appends_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            live = Path(directory) / "live.jsonl"
            acks = Path(directory) / "acks.jsonl"
            live.write_bytes(self.raw + b'{"later_live":true}\n')
            acks.write_bytes(self.ack_raw + b'{"later_ACK":true}\n')
            snapshot = g.read_candidate(self.base, self.analyzer, live)
            ack_raw, ack_objects = g.read_ack_prefix(snapshot, acks)
            self.assertEqual(snapshot.raw, self.raw)
            self.assertEqual(ack_raw, self.ack_raw)
            self.assertEqual(len(ack_objects), 112)

    def test_live_mutation_and_truncation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "live.jsonl"
            mutated = bytearray(self.raw)
            mutated[100] ^= 1
            path.write_bytes(mutated)
            with self.assertRaises(g.CheckpointError):
                g.read_candidate(self.base, self.analyzer, path)
            path.write_bytes(self.raw[:-1])
            with self.assertRaises(g.CheckpointError):
                g.read_candidate(self.base, self.analyzer, path)

    def test_ACK_mutation_and_truncation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "acks.jsonl"
            mutated = bytearray(self.ack_raw)
            mutated[100] ^= 1
            path.write_bytes(mutated)
            with self.assertRaises(g.CheckpointError):
                g.read_ack_prefix(self.snapshot, path)
            path.write_bytes(self.ack_raw[:-1])
            with self.assertRaises(g.CheckpointError):
                g.read_ack_prefix(self.snapshot, path)

    def test_checkpoint_mutation_and_truncation_fail_closed(self) -> None:
        original = g.regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "checkpoint.json"
            value = json.loads(original)
            value["attempts"][111]["receipt_sha256"] = "0" * 64
            path.write_bytes(json.dumps(value, sort_keys=True).encode() + b"\n")
            path.chmod(0o444)
            with self.assertRaises(g.CheckpointError):
                g.read_provenance(self.snapshot, self.ack_objects, checkpoint_path=path)
            path.chmod(0o644)
            path.write_bytes(original[:-2])
            path.chmod(0o444)
            with self.assertRaises(g.CheckpointError):
                g.read_provenance(self.snapshot, self.ack_objects, checkpoint_path=path)

    def test_O1C0161_incomplete_post_terminal_block_cannot_be_scored(self) -> None:
        _, _, trace, _ = g.validate_o1c0161_terminal_reference(self.analyzer)
        with self.assertRaises(self.analyzer.AnalysisError):
            self.analyzer.raw_window_medians(trace.receipts, 104)

    def test_atomic_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            payload = json.dumps({"ok": True}, sort_keys=True).encode() + b"\n"
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
            with self.assertRaises(g.CheckpointError):
                g.atomic_create(path, payload)


if __name__ == "__main__":
    unittest.main()
