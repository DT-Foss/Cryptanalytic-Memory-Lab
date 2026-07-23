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

    def test_exact_source_and_nested_boundaries(self) -> None:
        prefixes = self.capsule["source"]["prefixes"]
        self.assertEqual(
            prefixes["header_and_receipts_0_143"],
            {"bytes": 226327, "line_count": 145, "sha256": g.PREFIX_SHA256},
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_127_nested_O1C0180"],
            {
                "bytes": g.THROUGH_127_BYTES,
                "line_count": 129,
                "sha256": g.THROUGH_127_SHA256,
            },
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_135"],
            {
                "bytes": g.THROUGH_135_BYTES,
                "line_count": 137,
                "sha256": g.THROUGH_135_SHA256,
            },
        )
        for start in (128, 136):
            block = prefixes[f"block_{start}_{start + 7}"]
            self.assertEqual(block["line_count"], 8)
            self.assertEqual((block["bytes"], block["sha256"]), g.BLOCK_PINS[start])

    def test_receipts_ACKs_checkpoint_and_PID_are_contiguous(self) -> None:
        boundary = self.capsule["receipt_boundary"]
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(boundary["validated_status0_receipts"], 144)
        self.assertEqual(boundary["status_trajectory"], "144 x status0")
        self.assertTrue(boundary["receipt143_ACKed_and_ingested"])
        self.assertEqual(
            provenance["ACK_headerless_prefix_0_143"],
            {
                "bytes": g.ACK_PREFIX_BYTES,
                "line_count": 144,
                "sha256": g.ACK_PREFIX_SHA256,
            },
        )
        self.assertEqual(
            provenance["checkpoint_projection_0_143_bytes"],
            g.CHECKPOINT_PROJECTION_BYTES,
        )
        self.assertEqual(
            provenance["checkpoint_projection_0_143_sha256"],
            g.CHECKPOINT_PROJECTION_SHA256,
        )
        self.assertEqual(provenance["native_pid"], g.NATIVE_PID)
        self.assertTrue(provenance["same_solver_instance_through_sequence143"])

    def test_candidate_fraction_metrics_and_guards_are_exact(self) -> None:
        expected = {
            "block_128_135": (
                "1748032170844/1191070756951",
                "131271633920/54253002513",
                "22905003736908921525069609338949/58220790110243173897556345426530",
                "229467039211416465428480/64619164770023415217863",
                1.8844277276868444,
                {
                    "K_at_least_1_75": True,
                    "RP_at_least_1_5": False,
                    "RD_at_least_2": True,
                    "RW_at_most_1_25": True,
                },
                "NOT_GREEN",
            ),
            "block_136_143": (
                "58023364608/38421637321",
                "262543267840/111550361871",
                "453146106306961315576672923733152/1170052900110444335899594317075439",
                "5077881251752040202240/1428649182277956329197",
                1.8852913363595016,
                {
                    "K_at_least_1_75": True,
                    "RP_at_least_1_5": True,
                    "RD_at_least_2": True,
                    "RW_at_most_1_25": True,
                },
                "GREEN",
            ),
        }
        for name, (rp, rd, rw, k_squared, k_value, guards, state) in expected.items():
            window = self.capsule["windows"][name]
            relative = window["relative"]
            self.assertEqual(relative["RP"]["fraction"], rp)
            self.assertEqual(relative["RD"]["fraction"], rd)
            self.assertEqual(relative["RW"]["fraction"], rw)
            self.assertEqual(relative["K_squared"]["fraction"], k_squared)
            self.assertEqual(relative["K"], k_value)
            self.assertEqual(window["thresholds"], guards)
            self.assertEqual(window["routing_state"], state)
            self.assertEqual(window["qualifies"], state == "GREEN")

    def test_two_K_maximum_events_are_chronological(self) -> None:
        events = self.capsule["classification_events"]
        self.assertEqual(
            [(event["receipt_horizon"], event["trigger"]) for event in events],
            [
                (135, "PREDEFINED_NEW_K_MAXIMUM_EVENT"),
                (143, "PREDEFINED_NEW_K_MAXIMUM_EVENT"),
            ],
        )
        self.assertTrue(events[0]["earliest_predefined_event_in_bounded_snapshot"])
        self.assertTrue(events[1]["raises_same_snapshot_K_maximum_again"])
        self.assertEqual(events[0]["prior_K_maximum"], g.PINNED_K_MAXIMUM)
        self.assertEqual(events[1]["prior_K_maximum"], g.R135_K_MAXIMUM)

    def test_exact_K_squared_improvements_are_positive(self) -> None:
        trajectory = self.capsule["trajectory"]
        self.assertEqual(
            trajectory["r135_K_squared_improvement_over_pinned"]["fraction"],
            "126773435083628505650546285/412464128727059459335619529",
        )
        self.assertEqual(
            trajectory["r143_K_squared_improvement_over_pinned"]["fraction"],
            "20263199922966381442765375/65236407610358319860122611",
        )
        self.assertEqual(
            trajectory["r143_K_squared_improvement_over_r135"]["fraction"],
            "5722272498735899110130094080/1757691103120674581979006572373",
        )
        self.assertGreater(
            trajectory["r143_K_squared_improvement_over_r135"]["decimal"], 0
        )

    def test_repeat_GREEN_is_not_first_GREEN_event(self) -> None:
        observation = self.capsule["non_event_observations"]
        decision = self.capsule["decision"]
        self.assertEqual(observation["block_136_143_routing_state"], "GREEN")
        self.assertTrue(observation["repeat_GREEN_after_first_at_r127"])
        self.assertTrue(observation["repeat_GREEN_is_not_a_new_first_GREEN_event"])
        self.assertFalse(decision["first_GREEN_triggered"])
        self.assertTrue(decision["repeat_GREEN_observed"])
        self.assertTrue(self.capsule["trajectory"]["first_GREEN_remains_block_120_127"])

    def test_no_same_horizon_comparator_is_fabricated(self) -> None:
        comparator = self.capsule["same_horizon_comparator"]
        self.assertEqual(comparator["O1C0161_terminal_sequence"], 106)
        self.assertEqual(comparator["O1C0162_final_sequence"], 127)
        self.assertEqual(comparator["O1C0161_files_opened"], 0)
        self.assertEqual(comparator["O1C0162_files_opened"], 0)
        self.assertFalse(comparator["same_horizon_scores_fabricated"])
        self.assertEqual(comparator["metrics"], {})
        for block in ("128..135", "136..143"):
            self.assertEqual(
                comparator["coverage"][block]["O1C0162"],
                "NOT_COVERED_ARCHIVED_TRACE_ENDS_AT_SEQUENCE_127",
            )

    def test_next_policy_keeps_absolute_r159_fallback(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 159)
        self.assertTrue(policy["absolute_fallback_unchanged_from_O1C0180"])
        self.assertEqual(
            policy["seal_on"],
            [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 1.8852913363595016",
                "fixed fallback sequence 159",
            ],
        )
        self.assertEqual(
            policy["resolved_event_triggers"]["first_GREEN_disjoint_block"],
            "SATISFIED_AND_SEALED_AT_R127",
        )
        self.assertFalse(policy["PID_or_process_state_changed"])

    def test_zero_science_resource_and_claim_boundary(self) -> None:
        claims = self.capsule["claim_boundary"]
        resources = self.capsule["timing_and_resources"]
        self.assertEqual(claims["scientific_calls"], 0)
        self.assertEqual(claims["solver_calls"], 0)
        self.assertEqual(claims["live_bytes_beyond_receipt143_read"], 0)
        self.assertEqual(claims["archived_O1C0161_files_opened"], 0)
        self.assertEqual(claims["archived_O1C0162_files_opened"], 0)
        self.assertFalse(claims["same_horizon_scores_fabricated"])
        self.assertFalse(claims["key_or_bit_recovery_claimed"])
        self.assertFalse(claims["stop_or_switch_authorized"])
        self.assertEqual(resources["scientific_call_wall_seconds"], 0)
        self.assertEqual(resources["same_horizon_reference_bytes_read"], 0)

    def test_committed_o1c0180_is_pinned(self) -> None:
        pins = self.capsule["pinned_O1C0180"]
        self.assertEqual(pins["source_commit"], g.O1C0180_SOURCE_COMMIT)
        self.assertEqual(pins["capsule_sha256"], g.O1C0180_CAPSULE_SHA256)
        self.assertEqual(pins["generator_sha256"], g.O1C0180_GENERATOR_SHA256)
        self.assertEqual(pins["capsule_git_blob_oid"], g.O1C0180_CAPSULE_GIT_BLOB)
        self.assertEqual(pins["generator_git_blob_oid"], g.O1C0180_GENERATOR_GIT_BLOB)
        self.assertEqual(pins["nested_r127_prefix_sha256"], g.THROUGH_127_SHA256)

    def test_sealed_capsule_matches_regeneration(self) -> None:
        digest = g.verify_result(self.capsule)
        actual = g.regular_bytes(g.RESULT, "test result", require_0444=True)
        self.assertEqual(digest, g.sha256_bytes(actual))
        self.assertEqual(stat.S_IMODE(g.RESULT.stat().st_mode), 0o444)


class FailClosedTests(unittest.TestCase):
    parent_capsule: dict[str, Any]
    base: Any
    analyzer: Any
    snapshot: Any
    raw: bytes
    ack_raw: bytes
    ack_objects: tuple[dict[str, Any], ...]

    @classmethod
    def setUpClass(cls) -> None:
        parent_capsule, _, cls.base, cls.analyzer = g.load_o1c0180()
        cls.parent_capsule = cast(dict[str, Any], parent_capsule)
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
            root = Path(directory)
            live = root / "live.jsonl"
            acks = root / "acks.jsonl"
            live.write_bytes(self.raw + b'{"later_live":true}\n')
            acks.write_bytes(self.ack_raw + b'{"later_ACK":true}\n')
            snapshot = g.read_candidate(self.base, self.analyzer, live)
            ack_raw, ack_objects = g.read_ack_prefix(snapshot, acks)
            self.assertEqual(snapshot.raw, self.raw)
            self.assertEqual(ack_raw, self.ack_raw)
            self.assertEqual(len(ack_objects), 144)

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
            value["attempts"][143]["receipt_sha256"] = "0" * 64
            path.write_bytes(json.dumps(value, sort_keys=True).encode() + b"\n")
            path.chmod(0o444)
            with self.assertRaises(g.CheckpointError):
                g.read_provenance(
                    self.snapshot, self.ack_raw, self.ack_objects, checkpoint_path=path
                )
            path.chmod(0o644)
            path.write_bytes(original[:-2])
            path.chmod(0o444)
            with self.assertRaises(g.CheckpointError):
                g.read_provenance(
                    self.snapshot, self.ack_raw, self.ack_objects, checkpoint_path=path
                )

    def test_no_comparator_function_reads_any_file(self) -> None:
        with (
            mock.patch.object(
                g,
                "pread_exact",
                side_effect=AssertionError("no reference read allowed"),
            ),
            mock.patch.object(
                g,
                "regular_bytes",
                side_effect=AssertionError("no reference read allowed"),
            ),
        ):
            comparator = g.no_same_horizon_comparator(self.parent_capsule)
        self.assertFalse(comparator["same_horizon_scores_fabricated"])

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
