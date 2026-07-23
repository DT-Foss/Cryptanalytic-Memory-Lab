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
            prefixes["header_and_receipts_0_191"],
            {"bytes": 301543, "line_count": 193, "sha256": g.PREFIX_SHA256},
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_175_nested_O1C0183"],
            {
                "bytes": g.THROUGH_175_BYTES,
                "line_count": 177,
                "sha256": g.THROUGH_175_SHA256,
            },
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_183"],
            {
                "bytes": g.THROUGH_183_BYTES,
                "line_count": 185,
                "sha256": g.THROUGH_183_SHA256,
            },
        )
        for start in (176, 184):
            block = prefixes[f"block_{start}_{start + 7}"]
            self.assertEqual(block["line_count"], 8)
            self.assertEqual((block["bytes"], block["sha256"]), g.BLOCK_PINS[start])

    def test_receipts_ACKs_checkpoint_and_PID_are_contiguous(self) -> None:
        boundary = self.capsule["receipt_boundary"]
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(boundary["validated_status0_receipts"], 192)
        self.assertEqual(boundary["status_trajectory"], "192 x status0")
        self.assertTrue(boundary["receipt191_ACKed_and_ingested"])
        self.assertEqual(
            provenance["ACK_headerless_prefix_0_191"],
            {
                "bytes": g.ACK_PREFIX_BYTES,
                "line_count": 192,
                "sha256": g.ACK_PREFIX_SHA256,
            },
        )
        self.assertEqual(
            provenance["checkpoint_projection_0_191_bytes"],
            g.CHECKPOINT_PROJECTION_BYTES,
        )
        self.assertEqual(
            provenance["checkpoint_projection_0_191_sha256"],
            g.CHECKPOINT_PROJECTION_SHA256,
        )
        self.assertEqual(provenance["native_pid"], g.NATIVE_PID)
        self.assertTrue(provenance["same_solver_instance_through_sequence191"])

    def test_receipt191_is_status0_no_core(self) -> None:
        receipt = self.capsule["receipt_and_process_provenance"]["receipt191"]
        self.assertEqual(
            receipt,
            {
                "status": 0,
                "adopted_core": False,
                "result_core_width": 0,
                "observed_selector_generation": 1889,
            },
        )

    def test_candidate_fraction_metrics_and_guards_are_exact(self) -> None:
        expected = {
            "block_176_183": (
                "100041721856/70062985703",
                "358634103869440/134507217129623",
                "106037166915223612384266135503085/280951063159418362445180769142001",
                "2110492545140137048145920/554351601806064290987057",
                1.9511886356295662,
            ),
            "block_184_191": (
                "1711259600109/1191070756951",
                "52508653568/19809318663",
                "4394704447568734477531343549950/11584101765990898887882870861403",
                "29951979169012565346304/7864766724874327092171",
                1.9515057699793372,
            ),
        }
        guards = {
            "K_at_least_1_75": True,
            "RP_at_least_1_5": False,
            "RD_at_least_2": True,
            "RW_at_most_1_25": True,
        }
        for name, (rp, rd, rw, k_squared, k_value) in expected.items():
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

    def test_r191_fixed_fallback_is_only_event(self) -> None:
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["receipt_horizon"], 191)
        self.assertEqual(events[0]["trigger"], "FIXED_FALLBACK_SEQUENCE")
        self.assertEqual(events[0]["fixed_fallback_sequence"], 191)
        self.assertTrue(events[0]["fires_independently_of_block_metric_state"])
        self.assertFalse(self.capsule["decision"]["new_K_maximum_triggered"])

    def test_exact_deltas_are_below_pinned_maximum(self) -> None:
        trajectory = self.capsule["trajectory"]
        self.assertEqual(
            trajectory["r183_K_squared_delta_from_pinned"]["fraction"],
            "-18442585381648841616355125340925/69114902419297102892293379407798",
        )
        self.assertEqual(
            trajectory["r191_K_squared_delta_from_pinned"]["fraction"],
            "-15319844288702192050940284127/57679743003758272183010768082",
        )
        self.assertLess(trajectory["r183_K_squared_delta_from_pinned"]["decimal"], 0)
        self.assertLess(trajectory["r191_K_squared_delta_from_pinned"]["decimal"], 0)
        self.assertTrue(trajectory["r175_maximum_retained_at_r191"])

    def test_no_same_horizon_comparator_is_fabricated(self) -> None:
        comparator = self.capsule["same_horizon_comparator"]
        self.assertEqual(comparator["O1C0161_terminal_sequence"], 106)
        self.assertEqual(comparator["O1C0162_final_sequence"], 127)
        self.assertEqual(comparator["O1C0161_files_opened"], 0)
        self.assertEqual(comparator["O1C0162_files_opened"], 0)
        self.assertFalse(comparator["same_horizon_scores_fabricated"])
        self.assertEqual(comparator["metrics"], {})

    def test_next_policy_advances_to_r223(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 223)
        self.assertEqual(policy["fallback_spacing_receipts"], 32)
        self.assertEqual(
            policy["seal_on"],
            [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 2.018409419023735",
                "fixed fallback sequence 223",
            ],
        )
        self.assertFalse(policy["PID_or_process_state_changed"])

    def test_zero_science_resource_and_claim_boundary(self) -> None:
        claims = self.capsule["claim_boundary"]
        resources = self.capsule["timing_and_resources"]
        self.assertEqual(claims["scientific_calls"], 0)
        self.assertEqual(claims["solver_calls"], 0)
        self.assertEqual(claims["live_bytes_beyond_receipt191_read"], 0)
        self.assertEqual(claims["archived_O1C0161_files_opened"], 0)
        self.assertEqual(claims["archived_O1C0162_files_opened"], 0)
        self.assertFalse(claims["same_horizon_scores_fabricated"])
        self.assertFalse(claims["key_or_bit_recovery_claimed"])
        self.assertFalse(claims["stop_or_switch_authorized"])
        self.assertEqual(resources["scientific_call_wall_seconds"], 0)
        self.assertEqual(resources["same_horizon_reference_bytes_read"], 0)

    def test_committed_o1c0183_is_pinned(self) -> None:
        pins = self.capsule["pinned_O1C0183"]
        self.assertEqual(pins["source_commit"], g.O1C0183_SOURCE_COMMIT)
        self.assertEqual(pins["capsule_sha256"], g.O1C0183_CAPSULE_SHA256)
        self.assertEqual(pins["generator_sha256"], g.O1C0183_GENERATOR_SHA256)
        self.assertEqual(pins["capsule_git_blob_oid"], g.O1C0183_CAPSULE_GIT_BLOB)
        self.assertEqual(pins["generator_git_blob_oid"], g.O1C0183_GENERATOR_GIT_BLOB)
        self.assertEqual(pins["nested_r175_prefix_sha256"], g.THROUGH_175_SHA256)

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
        parent_capsule, _, cls.base, cls.analyzer = g.load_o1c0183()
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
            self.assertEqual(len(ack_objects), 192)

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
            value["attempts"][191]["receipt_sha256"] = "0" * 64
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
