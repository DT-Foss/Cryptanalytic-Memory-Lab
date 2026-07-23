from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast
from unittest import mock

import generate_checkpoint as g


class PinAndContractTests(unittest.TestCase):
    def test_parent_commit_tree_blob_SHA_and_ancestry_are_pinned(self) -> None:
        with mock.patch.object(
            g.os,
            "pread",
            side_effect=AssertionError("parent artifact pinning must not read LIVE"),
        ):
            capsule, capsule_raw, generator_raw, identity = (
                g.validate_parent_artifacts()
            )
        self.assertEqual(identity["source_commit"], g.O1C0186_SOURCE_COMMIT)
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0186_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0186_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0186_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0186_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_blob_oid"], g.O1C0186_CAPSULE_GIT_BLOB)
        self.assertEqual(
            identity["generator_git_blob_oid"], g.O1C0186_GENERATOR_GIT_BLOB
        )
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0186_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0186_GENERATOR_SHA256)
        self.assertEqual(capsule["attempt_id"], "O1C-0186")

    def test_all_natural_r223_fields_are_resolved(self) -> None:
        self.assertEqual(g.unresolved_placeholders(), ())
        self.assertTrue(g.r223_metrics_are_complete())
        self.assertEqual(g.pin("LIVE", "prefix_bytes"), 351687)
        self.assertEqual(g.pin("LIVE", "prefix_lines"), 225)
        self.assertEqual(g.pin("ACK", "prefix_bytes"), 143588)
        self.assertEqual(g.pin("ACK", "prefix_lines"), 224)
        self.assertEqual(g.pin("checkpoint", "projection_bytes"), 402766)
        self.assertEqual(g.pin("event", "next_fixed_fallback_sequence"), 255)

    def test_status_is_nonmutating_and_ready_or_sealed(self) -> None:
        with mock.patch.object(
            g.os,
            "pread",
            side_effect=AssertionError("status must not read LIVE or ACK"),
        ):
            status = g.status_document()
        expected = (
            "SEALED_NATURAL_R223_FIXED_FALLBACK"
            if g.RESULT.exists()
            else "READY_TO_SEAL_NATURAL_R223_FIXED_FALLBACK"
        )
        self.assertEqual(status["state"], expected)
        self.assertEqual(status["fixed_fallback_sequence"], 223)
        self.assertEqual(status["unresolved_count"], 0)
        self.assertEqual(status["result_exists"], g.RESULT.exists())
        self.assertFalse(status["r223_live_or_ACK_read_by_status"])

    def test_read_accounting_inputs_are_exact(self) -> None:
        self.assertEqual(g.PARENT_LIVE_PREAD_SIZES, (301543, 314079))
        self.assertEqual(g.PARENT_ACK_PREAD_SIZES, (123044, 128180))
        self.assertEqual(g.PARENT_LIVE_PREAD_BYTES, 615622)
        self.assertEqual(g.PARENT_ACK_PREAD_BYTES, 251224)
        self.assertEqual(g.PARENT_TOTAL_PREAD_BYTES, 866846)
        self.assertEqual(g.PARENT_PREAD_CALLS, 4)
        self.assertEqual(g.PARENT_ACK_VALIDATION_OCCURRENCES, 392)
        self.assertEqual(g.PARENT_LIVE_PREAD_BYTES + 351687, 967309)
        self.assertEqual(g.PARENT_ACK_PREAD_BYTES + 143588, 394812)
        self.assertEqual(g.PARENT_TOTAL_PREAD_BYTES + 351687 + 143588, 1362121)

    def test_parent_blob_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0186_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0186_GENERATOR, "test parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_atomic_create_remains_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            payload = json.dumps({"ok": True}, sort_keys=True).encode() + b"\n"
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(g.CheckpointError):
                g.atomic_create(path, payload)


class NaturalR223Tests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_only_fixed_fallback_is_classification_event(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R223_FIXED_FALLBACK",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["trigger"], "FIXED_FALLBACK_SEQUENCE")
        self.assertEqual(events[0]["receipt_horizon"], 223)
        decision = self.capsule["decision"]
        self.assertTrue(decision["fixed_fallback_r223_triggered"])
        self.assertFalse(decision["new_K_maximum_triggered"])
        self.assertTrue(decision["repeat_GREEN_observed"])
        self.assertFalse(decision["first_GREEN_triggered"])

    def test_r223_exact_repeat_GREEN_and_negative_delta(self) -> None:
        window = self.capsule["windows"]["block_216_223"]
        self.assertEqual(
            window["relative"]["K_squared"]["fraction"],
            "472417785879752981905/107421709184239073592",
        )
        self.assertEqual(window["relative"]["K"], 2.097090103983019)
        self.assertEqual(window["routing_state"], "GREEN")
        self.assertTrue(window["qualifies"])
        delta = self.capsule["trajectory"]["K_squared_delta_from_pinned_maximum"][
            "block_216_223"
        ]
        self.assertEqual(
            delta["fraction"],
            "-561369467077958168687462335/4471924610825255070069774264",
        )
        self.assertLess(delta["decimal"], 0)
        self.assertTrue(
            self.capsule["non_event_observations"][
                "first_GREEN_already_consumed_at_r127"
            ]
        )

    def test_full_accounting_and_ACK_semantics_are_exact(self) -> None:
        resources = self.capsule["timing_and_resources"]
        claims = self.capsule["claim_boundary"]
        self.assertEqual(resources["full_regeneration_pread_calls"], 6)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 967309)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 394812)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 1362121)
        self.assertEqual(claims["unique_ACK_sequences_covered"], 224)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 616)

    def test_full_build_uses_exact_six_path_size_offset_preads(self) -> None:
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
        expected_current_live = g.integer(
            g.pin("LIVE", "prefix_bytes"), "test current LIVE bytes"
        )
        expected_current_ACK = g.integer(
            g.pin("ACK", "prefix_bytes"), "test current ACK bytes"
        )
        self.assertEqual(
            observed,
            [
                (g.LIVE.resolve(), 301543, 0),
                (g.ACKS.resolve(), 123044, 0),
                (g.LIVE.resolve(), 314079, 0),
                (g.ACKS.resolve(), 128180, 0),
                (g.LIVE.resolve(), expected_current_live, 0),
                (g.ACKS.resolve(), expected_current_ACK, 0),
            ],
        )
        boundary = cast(dict[str, Any], capsule["receipt_boundary"])
        self.assertEqual(boundary["last_command_sequence"], 223)

    def test_sealed_capsule_matches_full_regeneration(self) -> None:
        capsule = g.build_capsule()
        self.assertEqual(
            g.verify_result(capsule), g.sha256_bytes(g.RESULT.read_bytes())
        )


if __name__ == "__main__":
    unittest.main()
