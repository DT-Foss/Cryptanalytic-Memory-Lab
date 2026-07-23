from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast
from unittest import mock

import archive_verify as av
import generate_checkpoint as g


def write_file(path: Path, payload: bytes, mode: int = 0o600) -> None:
    path.write_bytes(payload)
    path.chmod(mode)


class PinAndContractTests(unittest.TestCase):
    def test_parent_commit_tree_blob_SHA_and_ancestry_are_pinned(self) -> None:
        with mock.patch.object(
            g.os,
            "pread",
            side_effect=AssertionError("parent pinning must not read LIVE or ACK"),
        ):
            capsule, capsule_raw, generator_raw, identity = (
                g.validate_parent_artifacts()
            )
        self.assertEqual(identity["source_commit"], g.O1C0187_SOURCE_COMMIT)
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0187_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0187_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0187_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0187_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_blob_oid"], g.O1C0187_CAPSULE_GIT_BLOB)
        self.assertEqual(
            identity["generator_git_blob_oid"], g.O1C0187_GENERATOR_GIT_BLOB
        )
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0187_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0187_GENERATOR_SHA256)
        self.assertEqual(len(capsule_raw), 14005)
        self.assertEqual(len(generator_raw), 48202)
        self.assertEqual(capsule["attempt_id"], "O1C-0187")

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0187_CAPSULE, "parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0187_GENERATOR, "parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_r247_pins_and_accounting_are_exact(self) -> None:
        self.assertEqual(g.pin("LIVE", "prefix_bytes"), 389301)
        self.assertEqual(g.pin("LIVE", "prefix_lines"), 249)
        self.assertEqual(g.pin("ACK", "prefix_bytes"), 158996)
        self.assertEqual(g.pin("ACK", "prefix_lines"), 248)
        self.assertEqual(g.pin("checkpoint", "projection_bytes"), 446013)
        self.assertEqual(g.PARENT_LIVE_PREAD_SIZES, (301543, 314079, 351687))
        self.assertEqual(g.PARENT_ACK_PREAD_SIZES, (123044, 128180, 143588))
        self.assertEqual(g.PARENT_LIVE_PREAD_BYTES, 967309)
        self.assertEqual(g.PARENT_ACK_PREAD_BYTES, 394812)
        self.assertEqual(g.PARENT_TOTAL_PREAD_BYTES, 1362121)
        self.assertEqual(g.PARENT_ACK_VALIDATION_OCCURRENCES, 616)
        self.assertEqual(g.PARENT_TOTAL_PREAD_BYTES + 389301 + 158996, 1910418)
        self.assertEqual(
            g.expected_full_pread_calls(),
            (
                ("LIVE", 301543, 0),
                ("ACK", 123044, 0),
                ("LIVE", 314079, 0),
                ("ACK", 128180, 0),
                ("LIVE", 351687, 0),
                ("ACK", 143588, 0),
                ("LIVE", 389301, 0),
                ("ACK", 158996, 0),
            ),
        )

    def test_status_is_nonmutating(self) -> None:
        with (
            mock.patch.object(
                g.os,
                "pread",
                side_effect=AssertionError("status must not pread evidence"),
            ),
            mock.patch.object(
                g,
                "regular_bytes",
                side_effect=AssertionError("status must not read evidence"),
            ),
        ):
            status = g.status_document()
        expected = (
            "SEALED_NATURAL_R247_PREDEFINED_NEW_K_MAXIMUM"
            if g.RESULT.exists()
            else "READY_TO_SEAL_NATURAL_R247_PREDEFINED_NEW_K_MAXIMUM"
        )
        self.assertEqual(status["state"], expected)
        self.assertEqual(status["event_sequence"], 247)
        self.assertEqual(status["next_fixed_fallback_sequence"], 255)
        self.assertFalse(status["LIVE_ACK_checkpoint_PID_or_process_access_by_status"])

    def test_atomic_create_is_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            payload = b'{"ok":true}\n'
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(g.CheckpointError):
                g.atomic_create(path, payload)

    def test_parent_and_result_symlinks_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capsule_link = root / "parent-capsule.json"
            generator_link = root / "parent-generator.py"
            result_link = root / "result.json"
            capsule_link.symlink_to(g.O1C0187_CAPSULE)
            generator_link.symlink_to(g.O1C0187_GENERATOR)
            result_link.symlink_to(g.RESULT)
            with (
                mock.patch.object(g, "O1C0187_CAPSULE", capsule_link),
                self.assertRaises(g.CheckpointError),
            ):
                g.validate_parent_artifacts()
            with (
                mock.patch.object(g, "O1C0187_GENERATOR", generator_link),
                self.assertRaises(g.CheckpointError),
            ):
                g.validate_parent_artifacts()
            with (
                mock.patch.object(g, "RESULT", result_link),
                self.assertRaises(g.CheckpointError),
            ):
                g.verify_result({})

    def test_fresh_archive_capsule_materializes_and_mutation_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capsule = root / g.RESULT.name
            generator = root / g.O1C0187_GENERATOR.name
            write_file(capsule, g.RESULT.read_bytes(), 0o644)
            write_file(generator, Path(g.__file__).read_bytes(), 0o644)
            self.assertEqual(av.verify_archive(capsule, generator), av.CAPSULE_SHA256)
            self.assertEqual(capsule.stat().st_mode & 0o777, 0o444)

            mutated = root / "mutated.json"
            payload = bytearray(g.RESULT.read_bytes())
            payload[100] ^= 1
            write_file(mutated, bytes(payload), 0o644)
            with self.assertRaises(av.ArchiveVerificationError):
                av.verify_archive(mutated, generator)

            race_capsule = root / "race-capsule.json"
            race_generator = root / "race-generator.py"
            write_file(race_capsule, g.RESULT.read_bytes(), 0o644)
            write_file(race_generator, Path(g.__file__).read_bytes(), 0o644)
            generator_inode = race_generator.stat().st_ino

            def mutate_retained_generator_inode() -> None:
                descriptor = os.open(race_generator, os.O_WRONLY)
                try:
                    os.pwrite(descriptor, b"!", 0)
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)

            with self.assertRaisesRegex(
                av.ArchiveVerificationError, "generator: final"
            ):
                av.verify_archive(
                    race_capsule,
                    race_generator,
                    _after_initial_pin=mutate_retained_generator_inode,
                )
            self.assertEqual(race_generator.stat().st_ino, generator_inode)
            self.assertEqual(race_capsule.stat().st_mode & 0o777, 0o644)
            self.assertEqual(
                av.sha256_bytes(race_capsule.read_bytes()), av.CAPSULE_SHA256
            )

            symlink = root / "symlink.json"
            symlink.symlink_to(g.RESULT)
            with self.assertRaises(av.ArchiveVerificationError):
                av.verify_archive(symlink, generator)

    def test_exception_paths_close_owned_descriptors(self) -> None:
        archive_descriptors: list[int] = []
        real_archive_open = av.open_stable_regular

        def capture_archive_descriptor(
            path: Path, label: str
        ) -> tuple[int, os.stat_result]:
            descriptor, info = real_archive_open(path, label)
            archive_descriptors.append(descriptor)
            return descriptor, info

        with (
            mock.patch.object(
                av, "open_stable_regular", side_effect=capture_archive_descriptor
            ),
            mock.patch.object(av, "read_fd", side_effect=OSError("forced read error")),
            self.assertRaises(av.ArchiveVerificationError),
        ):
            av.pinned_file(
                g.RESULT,
                "forced archive read",
                av.CAPSULE_BYTES,
                av.CAPSULE_SHA256,
            )
        self.assertEqual(len(archive_descriptors), 1)
        with self.assertRaises(OSError):
            os.fstat(archive_descriptors[0])

        generator_descriptors: list[int] = []
        real_os_open = os.open

        def capture_generator_descriptor(path: Any, *args: Any, **kwargs: Any) -> int:
            descriptor = real_os_open(path, *args, **kwargs)
            generator_descriptors.append(descriptor)
            return descriptor

        with (
            mock.patch.object(g.os, "open", side_effect=capture_generator_descriptor),
            mock.patch.object(g.os, "fstat", side_effect=OSError("forced fstat error")),
            self.assertRaises(g.CheckpointError),
        ):
            g._open_regular(g.RESULT, "forced generator open")
        self.assertEqual(len(generator_descriptors), 1)
        with self.assertRaises(OSError):
            os.fstat(generator_descriptors[0])


class NaturalR247Tests(unittest.TestCase):
    capsule: dict[str, Any]
    base: Any
    analyzer: Any
    snapshot: Any
    ack_objects: tuple[dict[str, Any], ...]
    live_prefix: bytes
    ack_prefix: bytes

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())
        _, _, cls.base, cls.analyzer, _ = g.load_o1c0187()
        cls.snapshot = g.read_candidate(cls.base, cls.analyzer)
        _, ack_objects = g.read_ack_prefix(cls.snapshot)
        cls.ack_objects = cast(tuple[dict[str, Any], ...], ack_objects)
        cls.live_prefix = g.pread_exact(g.LIVE, 389301, "test LIVE prefix")
        cls.ack_prefix = g.pread_exact(g.ACKS, 158996, "test ACK prefix")

    def test_r247_is_the_only_chronological_classification_event(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R247_PREDEFINED_NEW_K_MAXIMUM_EVENT",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["receipt_horizon"], 247)
        self.assertEqual(events[0]["block"], "240..247")
        self.assertEqual(events[0]["trigger"], "PREDEFINED_NEW_K_MAXIMUM_EVENT")
        self.assertEqual(events[0]["previous_maximum_receipt_horizon"], 199)
        self.assertEqual(
            events[0]["K_squared_delta"]["fraction"],
            "8543779856291540150122374492160/7597106716675052011987166524533",
        )
        decision = self.capsule["decision"]
        self.assertTrue(decision["new_K_maximum_r247_triggered"])
        self.assertFalse(decision["fixed_fallback_r247_triggered"])
        self.assertFalse(decision["first_GREEN_triggered"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])

    def test_exact_r247_score_and_guards(self) -> None:
        window = self.capsule["windows"]["block_240_247"]
        self.assertEqual(
            window["relative"]["K_squared"]["fraction"],
            "343568826580407482880000/60830944122266382384983",
        )
        self.assertEqual(window["relative"]["K"], 2.376537093971352)
        self.assertEqual(window["relative"]["K_float_hex"], "0x1.30325e142b3e3p+1")
        self.assertEqual(
            window["thresholds"],
            {
                "K_at_least_1_75": True,
                "RD_at_least_2": True,
                "RP_at_least_1_5": True,
                "RW_at_most_1_25": True,
            },
        )
        self.assertTrue(window["qualifies"])
        self.assertEqual(window["routing_state"], "GREEN")
        previous = self.capsule["trajectory"]["previous_K_maximum_squared"]
        self.assertEqual(
            previous["fraction"],
            "919786329448894273372160/203343243489689663062467",
        )

    def test_first_GREEN_and_r223_fallback_remain_consumed(self) -> None:
        observations = self.capsule["non_event_observations"]
        self.assertTrue(observations["first_GREEN_already_consumed_at_r127"])
        self.assertTrue(observations["r223_fixed_fallback_already_consumed"])
        self.assertTrue(observations["block_240_247_repeat_GREEN"])
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 255)
        self.assertTrue(policy["fallback_not_reset_by_r247_maximum"])
        self.assertFalse(self.capsule["decision"]["fixed_fallback_r247_triggered"])

    def test_full_accounting_and_ACK_semantics_are_exact(self) -> None:
        resources = self.capsule["timing_and_resources"]
        claims = self.capsule["claim_boundary"]
        self.assertEqual(resources["full_regeneration_pread_calls"], 8)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 1356610)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 553808)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 1910418)
        self.assertEqual(claims["unique_ACK_sequences_covered"], 248)
        self.assertEqual(claims["nested_parent_ACK_validation_occurrences"], 616)
        self.assertEqual(claims["current_layer_ACK_validation_occurrences"], 248)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 864)

    def test_full_build_uses_exact_eight_path_size_offset_preads(self) -> None:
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
            g.build_capsule()
        self.assertEqual(
            observed,
            [
                (g.LIVE.resolve(), 301543, 0),
                (g.ACKS.resolve(), 123044, 0),
                (g.LIVE.resolve(), 314079, 0),
                (g.ACKS.resolve(), 128180, 0),
                (g.LIVE.resolve(), 351687, 0),
                (g.ACKS.resolve(), 143588, 0),
                (g.LIVE.resolve(), 389301, 0),
                (g.ACKS.resolve(), 158996, 0),
            ],
        )

    def test_later_appends_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            live = root / "LIVE.jsonl"
            acks = root / "ACKS.jsonl"
            write_file(live, self.live_prefix + b"later append ignored\n")
            write_file(acks, self.ack_prefix + b"later append ignored\n")
            snapshot = g.read_candidate(self.base, self.analyzer, live)
            raw, objects = g.read_ack_prefix(snapshot, acks)
        self.assertEqual(len(snapshot.trace.receipts), 248)
        self.assertEqual(raw, self.ack_prefix)
        self.assertEqual(len(objects), 248)

    def test_live_and_ACK_mutation_truncation_and_symlink_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            live_mutated = bytearray(self.live_prefix)
            live_mutated[100] ^= 1
            live_paths = (
                (root / "live-mutated", bytes(live_mutated)),
                (root / "live-truncated", self.live_prefix[:-1]),
            )
            for path, payload in live_paths:
                write_file(path, payload)
                with self.assertRaises(g.CheckpointError):
                    g.read_candidate(self.base, self.analyzer, path)
            ack_mutated = bytearray(self.ack_prefix)
            ack_mutated[100] ^= 1
            ack_paths = (
                (root / "ack-mutated", bytes(ack_mutated)),
                (root / "ack-truncated", self.ack_prefix[:-1]),
            )
            for path, payload in ack_paths:
                write_file(path, payload)
                with self.assertRaises(g.CheckpointError):
                    g.read_ack_prefix(self.snapshot, path)
            live_link = root / "live-link"
            ack_link = root / "ack-link"
            live_link.symlink_to(g.LIVE)
            ack_link.symlink_to(g.ACKS)
            with self.assertRaises(g.CheckpointError):
                g.read_candidate(self.base, self.analyzer, live_link)
            with self.assertRaises(g.CheckpointError):
                g.read_ack_prefix(self.snapshot, ack_link)

    def test_checkpoint_projection_semantically_bounds_valid_later_attempts(
        self,
    ) -> None:
        checkpoint_raw = g.regular_bytes(
            g.CHECKPOINT, "test checkpoint", require_0444=True
        )
        checkpoint = g.strict_json(checkpoint_raw, "test checkpoint")
        attempts = checkpoint["attempts"]
        self.assertIsInstance(attempts, list)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            later = cast(dict[str, Any], json.loads(json.dumps(checkpoint)))
            later_attempts = cast(list[Any], later["attempts"])
            later_attempts.append({"ignored": True})
            later["attempt_count"] = len(later_attempts)
            later_path = root / "checkpoint-later.json"
            write_file(
                later_path,
                json.dumps(later, sort_keys=True).encode() + b"\n",
                0o444,
            )
            provenance = g.validate_receipt_and_checkpoint(
                self.snapshot, self.ack_objects, later_path, g.PID_MANIFEST
            )
            self.assertEqual(provenance["checkpoint_projection_bytes"], 446013)
            self.assertEqual(
                provenance["checkpoint_projection_sha256"],
                "db6e85be262e4c5ee48c24ad9303d4398766e5088b32747ac5586c6bc7c5c899",
            )
            self.assertEqual(
                provenance["checkpoint_projection_semantics"],
                "semantically bounded attempts[:248] checkpoint projection after "
                "strict whole-current-file JSON parse; malformed current files "
                "fail closed",
            )

            mutated = cast(dict[str, Any], json.loads(json.dumps(checkpoint)))
            cast(list[dict[str, Any]], mutated["attempts"])[247]["status"] = 1
            mutated_path = root / "checkpoint-mutated.json"
            write_file(
                mutated_path,
                json.dumps(mutated, sort_keys=True).encode() + b"\n",
                0o444,
            )
            with self.assertRaises(g.CheckpointError):
                g.validate_receipt_and_checkpoint(
                    self.snapshot, self.ack_objects, mutated_path, g.PID_MANIFEST
                )
            truncated_path = root / "checkpoint-truncated.json"
            write_file(
                truncated_path, checkpoint_raw[: len(checkpoint_raw) // 2], 0o444
            )
            with self.assertRaises(g.CheckpointError):
                g.validate_receipt_and_checkpoint(
                    self.snapshot, self.ack_objects, truncated_path, g.PID_MANIFEST
                )

    def test_checkpoint_and_PID_symlinks_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checkpoint_link = root / "checkpoint-link"
            pid_link = root / "pid-link"
            checkpoint_link.symlink_to(g.CHECKPOINT)
            pid_link.symlink_to(g.PID_MANIFEST)
            with self.assertRaises(g.CheckpointError):
                g.validate_receipt_and_checkpoint(
                    self.snapshot, self.ack_objects, checkpoint_link, g.PID_MANIFEST
                )
            with self.assertRaises(g.CheckpointError):
                g.validate_receipt_and_checkpoint(
                    self.snapshot, self.ack_objects, g.CHECKPOINT, pid_link
                )

    def test_sealed_capsule_matches_full_regeneration(self) -> None:
        capsule = g.build_capsule()
        self.assertEqual(
            g.verify_result(capsule), g.sha256_bytes(g.RESULT.read_bytes())
        )


if __name__ == "__main__":
    unittest.main()
