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

    def test_exact_source_and_nested_parent_boundary(self) -> None:
        prefixes = self.capsule["source"]["prefixes"]
        self.assertEqual(
            prefixes["header_and_receipts_0_191"],
            {
                "bytes": g.THROUGH_191_BYTES,
                "line_count": g.THROUGH_191_LINES,
                "sha256": g.THROUGH_191_SHA256,
            },
        )
        self.assertEqual(
            prefixes["header_and_receipts_0_199"],
            {
                "bytes": g.PREFIX_BYTES,
                "line_count": g.PREFIX_LINES,
                "sha256": g.PREFIX_SHA256,
            },
        )
        self.assertEqual(
            prefixes["block_192_199"],
            {
                "bytes": g.BLOCK_192_BYTES,
                "line_count": 8,
                "sha256": g.BLOCK_192_SHA256,
            },
        )

    def test_parent_commit_tree_blob_sha_and_ancestry_are_pinned(self) -> None:
        pins = self.capsule["pinned_O1C0185"]
        self.assertEqual(pins["source_commit"], g.O1C0185_SOURCE_COMMIT)
        self.assertEqual(
            pins["ancestry_path_to_O1C0183_inclusive"], list(g.O1C0185_ANCESTRY)
        )
        self.assertEqual(pins["root_tree"], g.O1C0185_ROOT_TREE)
        self.assertEqual(pins["scratch_tree"], g.O1C0185_SCRATCH_TREE)
        self.assertEqual(pins["capsule_directory_tree"], g.O1C0185_CAPSULE_TREE)
        self.assertEqual(pins["capsule_sha256"], g.O1C0185_CAPSULE_SHA256)
        self.assertEqual(pins["generator_sha256"], g.O1C0185_GENERATOR_SHA256)
        self.assertEqual(pins["capsule_git_blob_oid"], g.O1C0185_CAPSULE_GIT_BLOB)
        self.assertEqual(pins["generator_git_blob_oid"], g.O1C0185_GENERATOR_GIT_BLOB)

    def test_exact_score_fractions_float_and_guards(self) -> None:
        window = self.capsule["windows"]["block_192_199"]
        medians = window["medians"]
        relative = window["relative"]
        self.assertEqual(
            medians["propagations_per_conflict"]["fraction"],
            "437921307703/4195328",
        )
        self.assertEqual(medians["decisions_per_conflict"]["fraction"], "10161/8192")
        self.assertEqual(
            medians["wall_microseconds_per_propagation"]["fraction"],
            "1986531504033259/11063291877960432",
        )
        self.assertEqual(relative["RP"]["fraction"], "1751685230812/1191070756951")
        self.assertEqual(relative["RD"]["fraction"], "525086535680/170723059317")
        self.assertEqual(
            relative["RW"]["fraction"],
            "1343855873663019168479171415221/3571423904087016965715738792782",
        )
        self.assertEqual(
            relative["K_squared"]["fraction"],
            "919786329448894273372160/203343243489689663062467",
        )
        self.assertEqual(relative["K"], g.NEW_K_MAXIMUM)
        self.assertEqual(relative["K_float_hex"], g.NEW_K_MAXIMUM_HEX)
        self.assertEqual(
            window["thresholds"],
            {
                "K_at_least_1_75": True,
                "RP_at_least_1_5": False,
                "RD_at_least_2": True,
                "RW_at_most_1_25": True,
            },
        )
        self.assertEqual(window["routing_state"], "NOT_GREEN")
        self.assertFalse(window["qualifies"])

    def test_r199_new_K_maximum_is_only_classification_event(self) -> None:
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["receipt_horizon"], 199)
        self.assertEqual(events[0]["trigger"], "PREDEFINED_NEW_K_MAXIMUM_EVENT")
        self.assertTrue(events[0]["fires_independently_of_GREEN_state"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["new_K_maximum_triggered"])
        self.assertFalse(decision["GREEN_triggered"])
        self.assertFalse(decision["fixed_fallback_r223_triggered"])

    def test_exact_positive_delta_supersedes_r175_maximum(self) -> None:
        trajectory = self.capsule["trajectory"]
        self.assertEqual(
            trajectory["new_K_squared_delta_from_previous_maximum"]["fraction"],
            "670107540447172511011707620105/1491307553845261586899675354914",
        )
        self.assertGreater(
            trajectory["new_K_squared_delta_from_previous_maximum"]["decimal"], 0
        )
        self.assertEqual(trajectory["previous_K_maximum_at_r175"], g.PREVIOUS_K_MAXIMUM)
        self.assertEqual(trajectory["new_K_maximum_at_r199"], g.NEW_K_MAXIMUM)
        self.assertTrue(trajectory["r175_maximum_superseded_at_r199"])
        self.assertTrue(trajectory["new_maximum_is_not_a_GREEN_event"])

    def test_receipts_ACKs_checkpoint_and_PID_are_contiguous(self) -> None:
        boundary = self.capsule["receipt_boundary"]
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(boundary["validated_status0_receipts"], 200)
        self.assertEqual(boundary["status_trajectory"], "200 x status0")
        self.assertTrue(boundary["receipt199_ACKed_and_ingested"])
        self.assertEqual(
            provenance["ACK_headerless_prefix_0_199"],
            {
                "bytes": g.ACK_PREFIX_BYTES,
                "line_count": g.ACK_PREFIX_LINES,
                "sha256": g.ACK_PREFIX_SHA256,
            },
        )
        self.assertEqual(
            provenance["checkpoint_projection_0_199_bytes"],
            g.CHECKPOINT_PROJECTION_BYTES,
        )
        self.assertEqual(
            provenance["checkpoint_projection_0_199_sha256"],
            g.CHECKPOINT_PROJECTION_SHA256,
        )
        self.assertEqual(provenance["native_pid"], g.NATIVE_PID)
        self.assertTrue(provenance["same_solver_instance_through_sequence199"])

    def test_receipt199_is_status0_no_core(self) -> None:
        receipt = self.capsule["receipt_and_process_provenance"]["receipt199"]
        self.assertEqual(
            receipt,
            {
                "status": 0,
                "adopted_core": False,
                "result_core_width": 0,
                "observed_selector_generation": 1897,
            },
        )

    def test_no_same_horizon_comparator_is_fabricated(self) -> None:
        comparator = self.capsule["same_horizon_comparator"]
        self.assertEqual(comparator["O1C0161_terminal_sequence"], 106)
        self.assertEqual(comparator["O1C0162_final_sequence"], 127)
        self.assertEqual(comparator["O1C0161_files_opened"], 0)
        self.assertEqual(comparator["O1C0162_files_opened"], 0)
        self.assertFalse(comparator["same_horizon_scores_fabricated"])
        self.assertEqual(comparator["metrics"], {})

    def test_next_policy_retains_absolute_r223_fallback(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 223)
        self.assertTrue(policy["fallback_is_absolute_and_not_reset_by_r199_K_event"])
        self.assertEqual(policy["receipts_until_fixed_fallback_after_r199"], 24)
        self.assertEqual(policy["new_pinned_K_maximum"], g.NEW_K_MAXIMUM)
        self.assertEqual(
            policy["seal_on"],
            [
                "natural nonzero/terminal status or public SAT model",
                "new K maximum above 2.126809550829623",
                "fixed fallback sequence 223",
            ],
        )

    def test_zero_science_resource_and_claim_boundary(self) -> None:
        claims = self.capsule["claim_boundary"]
        resources = self.capsule["timing_and_resources"]
        self.assertEqual(claims["scientific_calls"], 0)
        self.assertEqual(claims["solver_calls"], 0)
        self.assertEqual(claims["live_process_inspections_or_signals"], 0)
        self.assertEqual(claims["current_layer_live_bytes_beyond_receipt199_read"], 0)
        self.assertEqual(claims["archived_O1C0161_files_opened"], 0)
        self.assertEqual(claims["archived_O1C0162_files_opened"], 0)
        self.assertFalse(claims["same_horizon_scores_fabricated"])
        self.assertFalse(claims["key_or_bit_recovery_claimed"])
        self.assertFalse(claims["stop_or_switch_authorized"])
        self.assertEqual(resources["scientific_call_wall_seconds"], 0)
        self.assertEqual(resources["same_horizon_reference_bytes_read"], 0)
        self.assertEqual(claims["unique_ACK_sequences_covered"], 200)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 392)

    def test_full_regeneration_read_accounting_is_exact(self) -> None:
        source = self.capsule["source"]
        accounting = source["pread_accounting"]
        self.assertEqual(
            accounting["nested_parent_regeneration"],
            {
                "LIVE": {"calls": 1, "bytes": 301543},
                "ACK": {"calls": 1, "bytes": 123044},
                "total": {"calls": 2, "bytes": 424587},
            },
        )
        self.assertEqual(
            accounting["current_O1C0186_layer"],
            {
                "LIVE": {"calls": 1, "bytes": 314079},
                "ACK": {"calls": 1, "bytes": 128180},
                "total": {"calls": 2, "bytes": 442259},
            },
        )
        self.assertEqual(
            accounting["full_O1C0186_regeneration"],
            {
                "LIVE": {"calls": 2, "bytes": 615622},
                "ACK": {"calls": 2, "bytes": 251224},
                "total": {"calls": 4, "bytes": 866846},
            },
        )
        self.assertEqual(
            self.capsule["timing_and_resources"]["full_regeneration_preads"],
            {
                "calls": 4,
                "LIVE_calls": 2,
                "LIVE_bytes": 615622,
                "ACK_calls": 2,
                "ACK_bytes": 251224,
                "combined_bytes": 866846,
            },
        )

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
        parent_capsule, _, cls.base, cls.analyzer, _ = g.load_o1c0185()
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

    def test_full_build_uses_exact_four_path_size_offset_preads(self) -> None:
        real_open = os.open
        real_pread = os.pread
        descriptor_paths: dict[int, Path] = {}
        observed: list[tuple[Path, int, int]] = []

        def tracked_open(path: Any, *args: Any, **kwargs: Any) -> int:
            descriptor = real_open(path, *args, **kwargs)
            descriptor_paths[descriptor] = Path(os.fsdecode(path)).resolve()
            return descriptor

        def tracked_pread(descriptor: int, size: int, offset: int) -> bytes:
            path = descriptor_paths.get(descriptor)
            if path is None:
                raise AssertionError("pread descriptor has no observed path")
            observed.append((path, size, offset))
            return real_pread(descriptor, size, offset)

        with (
            mock.patch.object(g.os, "open", side_effect=tracked_open),
            mock.patch.object(g.os, "pread", side_effect=tracked_pread),
        ):
            capsule = g.build_capsule()
        self.assertEqual(
            observed,
            [
                (g.LIVE.resolve(), g.THROUGH_191_BYTES, 0),
                (g.ACKS.resolve(), g.PARENT_ACK_PREFIX_BYTES, 0),
                (g.LIVE.resolve(), g.PREFIX_BYTES, 0),
                (g.ACKS.resolve(), g.ACK_PREFIX_BYTES, 0),
            ],
        )
        boundary = cast(dict[str, Any], capsule["receipt_boundary"])
        self.assertEqual(boundary["last_command_sequence"], 199)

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
            self.assertEqual(len(ack_objects), 200)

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
            value["attempts"][199]["receipt_sha256"] = "0" * 64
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

    def test_parent_blob_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0185_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0185_GENERATOR, "test parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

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
