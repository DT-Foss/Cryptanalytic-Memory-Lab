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

    def test_exact_source_prefixes_and_nested_r71(self) -> None:
        prefixes = self.capsule["source"]["prefixes"]
        self.assertEqual(
            prefixes["header_and_receipts_0_95"],
            {"bytes": 151135, "line_count": 97, "sha256": g.PREFIX_SHA256},
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_71_nested_O1C0176"],
            {
                "bytes": 113671,
                "line_count": 73,
                "sha256": g.THROUGH_71_SHA256,
            },
        )
        for start in (72, 80, 88):
            block = prefixes[f"block_{start}_{start + 7}"]
            self.assertEqual(block["line_count"], 8)
            self.assertEqual((block["bytes"], block["sha256"]), g.BLOCK_PINS[start])

    def test_receipts_ACKs_checkpoint_and_PID_are_contiguous(self) -> None:
        boundary = self.capsule["receipt_boundary"]
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(boundary["validated_status0_receipts"], 96)
        self.assertEqual(boundary["status_trajectory"], "96 x status0")
        self.assertTrue(boundary["receipt95_ACKed_and_ingested"])
        self.assertTrue(boundary["native_pid_unchanged"])
        self.assertEqual(
            provenance["ACK_headerless_prefix_0_95"],
            {
                "bytes": 61420,
                "line_count": 96,
                "sha256": g.ACK_PREFIX_SHA256,
            },
        )
        self.assertTrue(provenance["all_receipt_ingested"])
        self.assertEqual(
            provenance["checkpoint_validated_at_least_through_sequence"], 95
        )
        self.assertEqual(
            provenance["checkpoint_projection_0_95_sha256"],
            g.CHECKPOINT_PROJECTION_SHA256,
        )
        self.assertEqual(provenance["native_pid"], g.NATIVE_PID)
        self.assertTrue(provenance["same_solver_instance_through_sequence95"])

    def test_candidate_fraction_metrics_and_guards_are_exact(self) -> None:
        expected = {
            "block_72_79": (
                "1714975726141/1191652192517",
                "307475672821760/149766161117103",
                "15511241640992530650574430092664/35389897365832840245119869871525",
                "128644380402095729315840/43539686328384987542649",
                1.718908510481363,
                {
                    "K_at_least_1_75": False,
                    "RP_at_least_1_5": False,
                    "RD_at_least_2": True,
                    "RW_at_most_1_25": True,
                },
            ),
            "block_80_87": (
                "1461402740223/1191070756951",
                "2152329709752320/906764269818927",
                "242250399575850404682073792382676/553038237863249256901383921341203",
                "1048473511898471564877189120/360006801743116728532203859",
                1.7065671379640515,
                {
                    "K_at_least_1_75": False,
                    "RP_at_least_1_5": False,
                    "RD_at_least_2": True,
                    "RW_at_most_1_25": True,
                },
            ),
            "block_88_95": (
                "3318300824093/2382141513902",
                "105017307136/54262951539",
                "5799796061476248247472630809251/14788996211678972800913852037244",
                "174239508406708244813824/64631014763952160397589",
                1.641923168908789,
                {
                    "K_at_least_1_75": False,
                    "RP_at_least_1_5": False,
                    "RD_at_least_2": False,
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

    def test_no_GREEN_or_new_K_maximum_at_fallback(self) -> None:
        event = self.capsule["classification_event"]
        trajectory = self.capsule["trajectory"]
        self.assertEqual(event["trigger"], "FIXED_FALLBACK_SEQUENCE_95")
        self.assertTrue(event["fallback_observed"])
        self.assertFalse(event["natural_nonzero_or_terminal_observed"])
        self.assertFalse(event["public_SAT_model_observed"])
        self.assertFalse(event["first_GREEN_observed"])
        self.assertFalse(event["new_K_maximum_above_1_7499074456632_observed"])
        self.assertEqual(trajectory["prior_K_maximum"], g.PRIOR_K_MAXIMUM)
        self.assertEqual(
            trajectory["prior_K_maximum_squared"]["fraction"],
            "72846312215996126045/23789067182657418241",
        )
        self.assertTrue(trajectory["current_K_maximum_remains_block_56_63"])
        self.assertFalse(trajectory["new_K_maximum_observed"])

    def test_same_horizon_comparisons_cover_all_new_blocks(self) -> None:
        comparator = self.capsule["same_horizon_comparator"]
        self.assertEqual(set(comparator["metrics"]), {"72..79", "80..87", "88..95"})
        ordering = comparator["ordering"]
        self.assertTrue(ordering["r79_candidate_between_references_on_K_RP_RD"])
        self.assertTrue(ordering["r87_candidate_between_references_on_K_RP_RD"])
        self.assertTrue(ordering["r95_candidate_between_references_on_K_RP"])
        self.assertTrue(ordering["r95_candidate_RD_below_both_references"])
        self.assertTrue(ordering["O1C0161_is_GREEN_at_all_three_horizons"])
        self.assertTrue(ordering["O1C0162_is_NOT_GREEN_at_all_three_horizons"])

    def test_next_sparse_observation_is_r127_or_event(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 127)
        self.assertEqual(
            policy["seal_on"],
            [
                "natural nonzero/terminal status or public SAT model",
                "first GREEN disjoint block",
                "new K maximum above 1.7499074456632",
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
        self.assertEqual(claims["live_bytes_beyond_receipt95_read"], 0)
        self.assertTrue(claims["classification_is_fixed_r95_descriptive_only"])
        self.assertFalse(claims["predictive_validity_claimed"])
        self.assertFalse(claims["causal_proof_claimed"])
        self.assertFalse(claims["key_or_bit_recovery_claimed"])
        self.assertFalse(claims["recovery_claimed"])
        self.assertFalse(decision["stop_authorized"])
        self.assertFalse(decision["switch_authorized"])
        self.assertFalse(decision["process_action_authorized"])

    def test_committed_o1c0176_is_pinned(self) -> None:
        pins = self.capsule["pinned_O1C0176"]
        self.assertEqual(pins["source_commit"], g.O1C0176_SOURCE_COMMIT)
        self.assertEqual(pins["capsule_sha256"], g.O1C0176_CAPSULE_SHA256)
        self.assertEqual(pins["generator_sha256"], g.O1C0176_GENERATOR_SHA256)
        self.assertEqual(pins["capsule_git_blob_oid"], g.O1C0176_CAPSULE_GIT_BLOB)
        self.assertEqual(pins["generator_git_blob_oid"], g.O1C0176_GENERATOR_GIT_BLOB)
        self.assertEqual(pins["nested_r71_prefix_sha256"], g.THROUGH_71_SHA256)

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
        _, _, cls.base, cls.analyzer = g.load_o1c0176()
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
            self.assertEqual(len(ack_objects), 96)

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
            value["attempts"][95]["receipt_sha256"] = "0" * 64
            path.write_bytes(json.dumps(value, sort_keys=True).encode() + b"\n")
            path.chmod(0o444)
            with self.assertRaises(g.CheckpointError):
                g.read_provenance(self.snapshot, self.ack_objects, checkpoint_path=path)
            path.chmod(0o644)
            path.write_bytes(original[:-2])
            path.chmod(0o444)
            with self.assertRaises(g.CheckpointError):
                g.read_provenance(self.snapshot, self.ack_objects, checkpoint_path=path)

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
