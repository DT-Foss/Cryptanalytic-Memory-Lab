from __future__ import annotations

import json
import os
import tempfile
import unittest
from fractions import Fraction
from pathlib import Path
from typing import Any, cast
from unittest import mock

import generate_checkpoint as g


def checkpoint_fixture(count: int = 3) -> dict[str, Any]:
    return {
        "schema": g.CHECKPOINT_SCHEMA,
        "attempt_id": g.CHECKPOINT_ATTEMPT_ID,
        "native_pid": g.NATIVE_PID,
        "single_native_pid": True,
        "same_solver_instance": True,
        "active_generation": 0,
        "attempts": [
            {
                "attempt_index": index,
                "status": 0,
                "native_pid": g.NATIVE_PID,
                "same_native_pid": True,
                "marker": f"attempt-{index}",
            }
            for index in range(count)
        ],
        "later_state": {"excluded": True},
    }


def assert_no_action(test: unittest.TestCase, value: object) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {
                "process_action_authorized",
                "stop_authorized",
                "switch_authorized",
                "PID_or_process_state_changed",
            }:
                test.assertIs(item, False, key)
            if key == "no_background_process_created":
                test.assertIs(item, True, key)
            assert_no_action(test, item)
    elif isinstance(value, list):
        for item in value:
            assert_no_action(test, item)


class ParentAndStatusTests(unittest.TestCase):
    def test_committed_O1C0196_git_parent_is_exact(self) -> None:
        with mock.patch.object(
            g.os,
            "pread",
            side_effect=AssertionError("parent identity pread evidence"),
        ):
            capsule, capsule_raw, generator_raw, identity = (
                g.validate_parent_artifacts()
            )
        self.assertEqual(capsule["attempt_id"], "O1C-0196")
        self.assertEqual(identity["source_commit"], g.O1C0196_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"],
            g.O1C0196_DIRECT_PARENT_COMMIT,
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0196_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0196_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0196_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0196_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 34_968)
        self.assertEqual(len(generator_raw), 82_220)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0196_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0196_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0196_CAPSULE,
            "parent capsule",
            require_0444=True,
        )
        generator = g.regular_bytes(
            g.O1C0196_GENERATOR,
            "parent generator",
            require_0444=False,
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_status_is_arithmetic_only_and_ready(self) -> None:
        with (
            mock.patch.object(
                g.os,
                "open",
                side_effect=AssertionError("status opened a file"),
            ),
            mock.patch.object(
                g.os,
                "pread",
                side_effect=AssertionError("status used pread"),
            ),
            mock.patch.object(
                g.subprocess,
                "run",
                side_effect=AssertionError("status invoked git"),
            ),
        ):
            status = g.status_document()
        self.assertEqual(
            status["state"],
            "COMMITTED_PARENT_AND_R463_SOLE_K_EVENT_READY_TO_SEAL",
        )
        self.assertEqual(status["event_sequence"], 463)
        self.assertEqual(status["next_fixed_fallback_sequence"], 479)
        self.assertFalse(status["result_filesystem_state_inspected"])
        assert_no_action(self, status)


class R463CapsuleTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_r463_strict_K_is_the_sole_trigger(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R463_PREDEFINED_NEW_K_MAXIMUM_EVENT",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(
            events[0]["trigger"],
            "PREDEFINED_STRICT_NEW_K_MAXIMUM_EVENT",
        )
        self.assertTrue(events[0]["sole_sealing_trigger"])
        self.assertFalse(events[0]["fixed_fallback_coevent"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["new_K_maximum_r463_triggered"])
        self.assertTrue(decision["new_K_maximum_is_sole_sealing_trigger"])
        self.assertFalse(decision["fixed_fallback_r463_triggered"])
        self.assertEqual(decision["fixed_fallback_sequence_retained"], 479)
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])
        self.assertFalse(decision["public_model_triggered"])

    def test_r455_is_below_r447_and_r463_is_first_strict_maximum(self) -> None:
        windows = self.capsule["windows"]
        stable = Fraction(windows["block_448_455"]["relative"]["K_squared"]["fraction"])
        event = Fraction(windows["block_456_463"]["relative"]["K_squared"]["fraction"])
        self.assertEqual(
            stable,
            Fraction(133028431212072305208320, 24279284531013604332447),
        )
        self.assertLessEqual(stable, g.RETAINED_K_MAXIMUM_SQUARED)
        self.assertEqual(event, g.NEW_K_MAXIMUM_SQUARED)
        self.assertGreater(event, g.RETAINED_K_MAXIMUM_SQUARED)
        trajectory = self.capsule["trajectory"]
        self.assertEqual(
            trajectory["K_squared_delta_from_r447_maximum"]["fraction"],
            "237805621427726267767792640/739453515818653760142306447",
        )
        self.assertEqual(
            trajectory["first_strict_new_K_window_since_r447"],
            "456..463",
        )
        self.assertEqual(
            trajectory["resulting_pinned_K_maximum"],
            2.5278320875425995,
        )

    def test_event_and_stable_boundaries_are_exact(self) -> None:
        source = self.capsule["source"]
        self.assertEqual(source["prefix"]["bytes"], 728_213)
        self.assertEqual(source["prefix"]["lines"], 465)
        self.assertEqual(
            source["prefix"]["sha256"],
            "03d055fa29b900702792355de4061a6c39e3ae312f041f0c44090029c7b0c237",
        )
        self.assertEqual(source["block_456_463"]["bytes"], 12_552)
        self.assertEqual(
            source["block_456_463"]["sha256"],
            "80f0515e8048568050fd5e0cc86758be521a0a8bbf952459785e4874b15e8cdd",
        )
        self.assertEqual(source["ACK_block_456_463"]["bytes"], 5_136)
        self.assertEqual(
            source["ACK_block_456_463"]["sha256"],
            "a5adbb471df47ce582af1d43aa14e2bfe66ceaa59748f16e6d0070eaf62ee9ff",
        )
        stable = source["stable_r455"]
        self.assertEqual(stable["LIVE_prefix"]["bytes"], 715_661)
        self.assertEqual(stable["ACK_prefix"]["bytes"], 292_532)
        self.assertEqual(stable["checkpoint_projection"]["bytes"], 821_289)
        self.assertEqual(
            stable["checkpoint_projection"]["raw_event_boundary_bytes"],
            821_305,
        )
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(provenance["receipt463"]["line_bytes"], 1_569)
        self.assertEqual(
            provenance["receipt463"]["line_sha256"],
            "c2835d49cc8e3c8a9351fc9fdfe55f9f82c8d92e28fc24fa454ce6b9063caff7",
        )
        self.assertEqual(provenance["ACK463_selector_generation"], 2_162)
        self.assertEqual(
            self.capsule["recorded_at"],
            "2026-07-23T11:24:05+02:00",
        )
        self.assertEqual(
            self.capsule["ACK_prefix_sha256"],
            "d18da4ae75c810157462035933ea62c5890d8cdc212bb1226cb0165b1052383c",
        )
        checkpoint = provenance["checkpoint_projection"]
        self.assertEqual(checkpoint["attempts"], 464)
        self.assertEqual(checkpoint["bytes"], 835_718)
        self.assertEqual(checkpoint["raw_event_boundary_bytes"], 835_734)
        self.assertEqual(
            checkpoint["sha256"],
            "2cea94148f6f4502080e408a20db3994b5c7002061bc9df0d2e890f8e985864f",
        )

    def test_exact_26_pread_and_4200_ACK_accounting(self) -> None:
        contract = self.capsule["source"]["pread_accounting"]
        fixture = contract["ordered_full_pread_fixture"]
        self.assertEqual(len(fixture), 26)
        self.assertEqual(
            fixture[-2],
            {"ordinal": 25, "stream": "LIVE", "bytes": 728_213, "offset": 0},
        )
        self.assertEqual(
            fixture[-1],
            {"ordinal": 26, "stream": "ACK", "bytes": 297_668, "offset": 0},
        )
        full = contract["full_O1C0198_replay"]
        self.assertEqual(full["calls"], 26)
        self.assertEqual(full["LIVE"], {"calls": 13, "bytes": 6_592_536})
        self.assertEqual(full["ACK"], {"calls": 13, "bytes": 2_693_540})
        self.assertEqual(full["combined_bytes"], 9_286_076)
        ack = contract["ACK_validation"]
        self.assertEqual(ack["full_occurrences"], 4_200)
        self.assertEqual(ack["unique_sequences"], 464)

    def test_no_action_and_r479_is_retained(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 479)
        self.assertTrue(policy["fallback_retained_after_r463_maximum"])
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertFalse(provenance["PID_manifest_accessed"])
        assert_no_action(self, self.capsule)

    def test_build_uses_only_exact_r463_boundary_preads(self) -> None:
        real_open = os.open
        real_pread = os.pread
        descriptor_paths: dict[int, Path] = {}
        observed: list[tuple[Path, int, int]] = []

        def tracked_open(
            path: os.PathLike[str] | str,
            flags: int,
            *args: Any,
        ) -> int:
            descriptor = real_open(path, flags, *args)
            descriptor_paths[descriptor] = Path(path)
            return descriptor

        def tracked_pread(descriptor: int, size: int, offset: int) -> bytes:
            observed.append((descriptor_paths[descriptor], size, offset))
            return real_pread(descriptor, size, offset)

        with (
            mock.patch.object(g.os, "open", side_effect=tracked_open),
            mock.patch.object(g.os, "pread", side_effect=tracked_pread),
            mock.patch.object(
                g.os,
                "kill",
                side_effect=AssertionError("process signal attempted"),
            ),
        ):
            regenerated = g.build_capsule()
        self.assertEqual(regenerated, self.capsule)
        self.assertEqual(
            observed,
            [
                (g.LIVE, 728_213, 0),
                (g.ACKS, 297_668, 0),
                (g.CHECKPOINT, 835_734, 0),
            ],
        )
        self.assertNotIn(g.PID_MANIFEST, [path for path, _, _ in observed])


class BoundarySafetyTests(unittest.TestCase):
    def test_projection_excludes_later_attempts(self) -> None:
        checkpoint = checkpoint_fixture()
        _, projection = g.checkpoint_projection(checkpoint, 2)
        changed = checkpoint_fixture()
        changed["attempts"][2]["status"] = True
        changed["later_state"] = {"changed": True}
        _, changed_projection = g.checkpoint_projection(changed, 2)
        self.assertEqual(projection, changed_projection)
        self.assertEqual(len(json.loads(projection)["attempts"]), 2)

    def test_raw_boundary_rejects_padding_before_attempt(self) -> None:
        attempts = checkpoint_fixture()["attempts"]
        encoded = [
            g.canonical_bytes(attempt).removesuffix(b"\n") for attempt in attempts
        ]
        raw = b'{"attempts":[' + b",".join(encoded)
        boundary = raw.find(encoded[1]) + len(encoded[1])
        g.validate_bounded_raw_boundary(raw, attempts, 2, boundary)
        with self.assertRaisesRegex(g.CheckpointError, "raw attempt boundary"):
            g.validate_bounded_raw_boundary(b"x" + raw, attempts, 2, boundary)

    def test_bool_is_rejected_as_integer(self) -> None:
        checkpoint = checkpoint_fixture()
        checkpoint["attempts"][1]["status"] = True
        with self.assertRaisesRegex(g.CheckpointError, "not an integer"):
            g.checkpoint_projection(checkpoint, 2)
        with self.assertRaisesRegex(g.CheckpointError, "not an integer"):
            g.validate_bounded_raw_boundary(b"{}", checkpoint["attempts"], True, 1)

    def test_strict_json_rejects_duplicates_and_nonfinite(self) -> None:
        for payload in (
            b'{"outer":{"key":1,"key":2}}',
            b'{"value":NaN}',
            b'{"value":Infinity}',
        ):
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                    g.strict_json(payload, "test")

    def test_atomic_create_is_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            payload = b'{"sealed":true}\n'
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(g.CheckpointError):
                g.atomic_create(path, payload)


if __name__ == "__main__":
    unittest.main()
