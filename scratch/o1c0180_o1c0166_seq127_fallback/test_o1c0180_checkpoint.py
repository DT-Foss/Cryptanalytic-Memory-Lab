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

    def test_exact_source_prefix_and_nested_boundaries(self) -> None:
        prefixes = self.capsule["source"]["prefixes"]
        self.assertEqual(
            prefixes["header_and_receipts_0_127"],
            {"bytes": 201255, "line_count": 129, "sha256": g.PREFIX_SHA256},
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_111_nested_O1C0179"],
            {
                "bytes": g.THROUGH_111_BYTES,
                "line_count": 113,
                "sha256": g.THROUGH_111_SHA256,
            },
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_119"],
            {
                "bytes": g.THROUGH_119_BYTES,
                "line_count": 121,
                "sha256": g.THROUGH_119_SHA256,
            },
        )
        for start in (112, 120):
            block = prefixes[f"block_{start}_{start + 7}"]
            self.assertEqual(block["line_count"], 8)
            self.assertEqual((block["bytes"], block["sha256"]), g.BLOCK_PINS[start])

    def test_receipts_ACKs_checkpoint_and_PID_are_contiguous(self) -> None:
        boundary = self.capsule["receipt_boundary"]
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(boundary["validated_status0_receipts"], 128)
        self.assertEqual(boundary["status_trajectory"], "128 x status0")
        self.assertTrue(boundary["receipt127_ACKed_and_ingested"])
        self.assertEqual(
            provenance["ACK_headerless_prefix_0_127"],
            {
                "bytes": g.ACK_PREFIX_BYTES,
                "line_count": 128,
                "sha256": g.ACK_PREFIX_SHA256,
            },
        )
        self.assertTrue(provenance["all_receipt_ingested"])
        self.assertEqual(
            provenance["checkpoint_projection_0_127_sha256"],
            g.CHECKPOINT_PROJECTION_SHA256,
        )
        self.assertEqual(provenance["native_pid"], g.NATIVE_PID)
        self.assertTrue(provenance["same_solver_instance_through_sequence127"])

    def test_candidate_fraction_metrics_and_guards_are_exact(self) -> None:
        expected = {
            "block_112_119": (
                "1577805516634/1191070756951",
                "128194955/52353366",
                "37814584675672944715454352911600/99425533425334539951818154187323",
                "101133353601823690735/31178281635276373533",
                1.8010307030625372,
                {
                    "K_at_least_1_75": True,
                    "RP_at_least_1_5": False,
                    "RD_at_least_2": True,
                    "RW_at_most_1_25": True,
                },
                "NOT_GREEN",
            ),
            "block_120_127": (
                "106341584231/70062985703",
                "262543267840/128819377599",
                "441590068037383583208825685852/1103467482997778651395266030537",
                "27919267031289353431040/9025470210988095467097",
                1.7588025543399,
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

    def test_dual_metric_events_and_fixed_fallback_are_distinct(self) -> None:
        events = self.capsule["classification_events"]
        trajectory = self.capsule["trajectory"]
        self.assertEqual(
            [(event["receipt_horizon"], event["trigger"]) for event in events],
            [
                (119, "PREDEFINED_NEW_K_MAXIMUM_EVENT"),
                (127, "FIRST_GREEN_DISJOINT_BLOCK"),
                (127, "FIXED_FALLBACK_SEQUENCE"),
            ],
        )
        self.assertEqual(
            trajectory["K_squared_improvement_over_prior_maximum"]["fraction"],
            "3632959220976459271975/34202574953898181765701",
        )
        self.assertTrue(trajectory["new_K_maximum_observed_at_block_112_119"])
        self.assertTrue(trajectory["block_112_119_NOT_GREEN_solely_due_to_RP"])
        self.assertTrue(trajectory["first_GREEN_observed_at_block_120_127"])
        self.assertTrue(
            trajectory["fixed_fallback_r127_reached_independently_of_metric_state"]
        )

    def test_first_GREEN_is_first_across_all_disjoint_blocks(self) -> None:
        windows = self.capsule["windows"]
        for start in range(8, 120, 8):
            self.assertFalse(windows[f"block_{start}_{start + 7}"]["qualifies"])
        self.assertTrue(windows["block_120_127"]["qualifies"])

    def test_comparator_is_only_same_horizon_O1C0162(self) -> None:
        comparator = self.capsule["same_horizon_comparator"]
        source = comparator["sources"]["later_terminal_O1C0162_prefix"]
        self.assertEqual(
            source["header_and_receipts_0_127"],
            {
                "bytes": g.O1C0162_PREFIX_BYTES,
                "line_count": 129,
                "sha256": g.O1C0162_PREFIX_SHA256,
            },
        )
        self.assertEqual(
            comparator["sources"]["successful_O1C0161"]["files_opened_by_O1C0180"],
            0,
        )
        for name in ("112..119", "120..127"):
            metrics = comparator["metrics"][name]
            self.assertEqual(
                set(metrics), {"candidate_O1C0166", "later_terminal_O1C0162"}
            )
            self.assertEqual(
                comparator["coverage"][name]["O1C0161"],
                "NOT_COVERED_TERMINAL_AT_SEQUENCE_106",
            )

    def test_reference_exact_states(self) -> None:
        metrics = self.capsule["same_horizon_comparator"]["metrics"]
        expected = {
            "112..119": (
                "1136760589971201/935678791746560",
                "88148548733/32739938304",
                "56652637195055624053027380915777/39416137901588656699817718081325",
                1.2583275462015073,
            ),
            "120..127": (
                "121796435174665/93567879174656",
                "21515389/10180382",
                "1201299107448768045019368936885498/1059560206718011978700731328401859",
                1.4629212378539764,
            ),
        }
        for block, (rp, rd, rw, k_value) in expected.items():
            metric = metrics[block]["later_terminal_O1C0162"]
            self.assertEqual(metric["RP"]["fraction"], rp)
            self.assertEqual(metric["RD"]["fraction"], rd)
            self.assertEqual(metric["RW"]["fraction"], rw)
            self.assertEqual(metric["K"], k_value)
            self.assertEqual(metric["routing_state"], "NOT_GREEN")

    def test_next_sparse_policy_advances_to_r159(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 159)
        self.assertEqual(policy["fallback_spacing_receipts"], 32)
        self.assertEqual(
            policy["seal_on"],
            [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 1.8010307030625372",
                "fixed fallback sequence 159",
            ],
        )
        self.assertEqual(
            policy["resolved_event_triggers"]["first_GREEN_disjoint_block"],
            "SATISFIED_AND_SEALED_AT_R127",
        )
        self.assertTrue(
            policy["resolved_event_triggers"][
                "repeat_GREEN_is_not_a_new_first_GREEN_event"
            ]
        )
        self.assertTrue(policy["no_background_process_created"])
        self.assertFalse(policy["PID_or_process_state_changed"])

    def test_zero_science_resource_and_claim_boundary(self) -> None:
        claims = self.capsule["claim_boundary"]
        resources = self.capsule["timing_and_resources"]
        self.assertEqual(claims["scientific_calls"], 0)
        self.assertEqual(claims["solver_calls"], 0)
        self.assertEqual(claims["live_bytes_beyond_receipt127_read"], 0)
        self.assertEqual(claims["archived_O1C0161_files_opened"], 0)
        self.assertFalse(claims["key_or_bit_recovery_claimed"])
        self.assertFalse(claims["stop_or_switch_authorized"])
        self.assertEqual(resources["scientific_call_wall_seconds"], 0)
        self.assertEqual(resources["new_processes"], 0)
        self.assertEqual(resources["live_prefix_bytes_read"], g.PREFIX_BYTES)

    def test_committed_o1c0179_is_pinned(self) -> None:
        pins = self.capsule["pinned_O1C0179"]
        self.assertEqual(pins["source_commit"], g.O1C0179_SOURCE_COMMIT)
        self.assertEqual(pins["capsule_sha256"], g.O1C0179_CAPSULE_SHA256)
        self.assertEqual(pins["generator_sha256"], g.O1C0179_GENERATOR_SHA256)
        self.assertEqual(pins["capsule_git_blob_oid"], g.O1C0179_CAPSULE_GIT_BLOB)
        self.assertEqual(pins["generator_git_blob_oid"], g.O1C0179_GENERATOR_GIT_BLOB)
        self.assertEqual(pins["nested_r111_prefix_sha256"], g.THROUGH_111_SHA256)

    def test_sealed_capsule_matches_regeneration(self) -> None:
        digest = g.verify_result(self.capsule)
        actual = g.regular_bytes(g.RESULT, "test result", require_0444=True)
        self.assertEqual(digest, g.sha256_bytes(actual))
        self.assertEqual(stat.S_IMODE(g.RESULT.stat().st_mode), 0o444)


class FailClosedTests(unittest.TestCase):
    parent: Any
    base: Any
    analyzer: Any
    snapshot: Any
    raw: bytes
    ack_raw: bytes
    ack_objects: tuple[dict[str, Any], ...]

    @classmethod
    def setUpClass(cls) -> None:
        _, cls.parent, cls.base, cls.analyzer = g.load_o1c0179()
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

    def test_reference_uses_one_bounded_pread(self) -> None:
        real_pread = os.pread
        with mock.patch.object(g.os, "pread", wraps=real_pread) as observed:
            snapshot, _ = g.read_o1c0162_reference(self.base, self.analyzer)
        self.assertEqual(len(snapshot.raw), g.O1C0162_PREFIX_BYTES)
        self.assertEqual(observed.call_count, 1)
        self.assertEqual(observed.call_args.args[1:], (g.O1C0162_PREFIX_BYTES, 0))

    def test_later_live_ACK_and_reference_appends_are_ignored(self) -> None:
        reference = g.pread_exact(
            g.O1C0162_LIVE, g.O1C0162_PREFIX_BYTES, "test reference prefix"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            live = root / "live.jsonl"
            acks = root / "acks.jsonl"
            ref = root / "reference.jsonl"
            live.write_bytes(self.raw + b'{"later_live":true}\n')
            acks.write_bytes(self.ack_raw + b'{"later_ACK":true}\n')
            ref.write_bytes(reference + b'{"later_reference":true}\n')
            snapshot = g.read_candidate(self.base, self.analyzer, live)
            ack_raw, ack_objects = g.read_ack_prefix(snapshot, acks)
            ref_snapshot, _ = g.read_o1c0162_reference(self.base, self.analyzer, ref)
            self.assertEqual(snapshot.raw, self.raw)
            self.assertEqual(ack_raw, self.ack_raw)
            self.assertEqual(len(ack_objects), 128)
            self.assertEqual(ref_snapshot.raw, reference)

    def test_live_and_reference_mutation_or_truncation_fail_closed(self) -> None:
        reference = g.pread_exact(
            g.O1C0162_LIVE, g.O1C0162_PREFIX_BYTES, "test reference prefix"
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trace.jsonl"
            for raw, reader in (
                (self.raw, lambda p: g.read_candidate(self.base, self.analyzer, p)),
                (
                    reference,
                    lambda p: g.read_o1c0162_reference(self.base, self.analyzer, p),
                ),
            ):
                mutated = bytearray(raw)
                mutated[100] ^= 1
                path.write_bytes(mutated)
                with self.assertRaises(g.CheckpointError):
                    reader(path)
                path.write_bytes(raw[:-1])
                with self.assertRaises(g.CheckpointError):
                    reader(path)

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
            value["attempts"][127]["receipt_sha256"] = "0" * 64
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

    def test_O1C0161_terminal_analyzer_is_never_called(self) -> None:
        scores = g.score_candidate(self.snapshot, g.load_o1c0179()[0], self.analyzer)
        with mock.patch.object(
            self.parent,
            "validate_o1c0161_terminal_reference",
            side_effect=AssertionError("must not open O1C-0161"),
        ):
            comparator = cast(
                dict[str, Any],
                g.build_comparator(
                    {112: scores[112], 120: scores[120]},
                    g.load_o1c0179()[0],
                    self.base,
                    self.analyzer,
                ),
            )
        self.assertTrue(comparator["ordering"]["O1C0161_post_r106_scores_omitted"])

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
