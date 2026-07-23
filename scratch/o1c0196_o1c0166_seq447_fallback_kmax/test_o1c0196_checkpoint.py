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


def checkpoint_fixture(attempt_count: int = 3) -> dict[str, Any]:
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
            for index in range(attempt_count)
        ],
        "later_state": {"excluded": True},
    }


def assert_no_process_authority(test: unittest.TestCase, value: object) -> None:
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
            assert_no_process_authority(test, item)
    elif isinstance(value, list):
        for item in value:
            assert_no_process_authority(test, item)


class ParentAndStatusTests(unittest.TestCase):
    def test_committed_parent_commit_tree_blob_mode_hash_and_contract_are_exact(
        self,
    ) -> None:
        with mock.patch.object(
            g.os,
            "pread",
            side_effect=AssertionError("parent identity must not pread evidence"),
        ):
            capsule, capsule_raw, generator_raw, identity = (
                g.validate_parent_artifacts()
            )
        self.assertEqual(capsule["attempt_id"], "O1C-0195")
        self.assertEqual(identity["source_commit"], g.O1C0195_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"],
            g.O1C0195_DIRECT_PARENT_COMMIT,
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0195_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0195_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0195_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0195_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 19_707)
        self.assertEqual(len(generator_raw), 62_003)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0195_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0195_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0195_CAPSULE,
            "test O1C-0195 capsule",
            require_0444=True,
        )
        generator = g.regular_bytes(
            g.O1C0195_GENERATOR,
            "test O1C-0195 generator",
            require_0444=False,
        )
        with self.assertRaises(g.ScaffoldError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.ScaffoldError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_all_selected_event_pins_are_resolved(self) -> None:
        self.assertEqual(g.unresolved_branch_pins(g.BRANCH_R447_FALLBACK), ())
        self.assertEqual(
            g.required_pin_documents(g.BRANCH_R447_FALLBACK)[-1][0], "R447_EVENT_PINS"
        )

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
            "COMMITTED_PARENT_AND_R447_COEVENT_RESOLVED_READY_TO_SEAL",
        )
        self.assertEqual(status["unresolved_pin_count"], 0)
        self.assertEqual(status["event_sequence"], 447)
        self.assertEqual(status["next_fixed_fallback_sequence"], 479)
        self.assertFalse(status["result_filesystem_state_inspected"])
        self.assertFalse(status["LIVE_ACK_checkpoint_PID_or_process_access_by_status"])
        assert_no_process_authority(self, status)


class AuditedR447CapsuleTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_fixed_fallback_and_strict_new_K_are_coevents_neither_sole(
        self,
    ) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R447_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(
            [event["trigger"] for event in events],
            [
                "FIXED_FALLBACK_SEQUENCE",
                "PREDEFINED_STRICT_NEW_K_MAXIMUM_EVENT",
            ],
        )
        self.assertFalse(events[0]["sole_sealing_trigger"])
        self.assertTrue(events[0]["new_K_maximum_coevent"])
        self.assertFalse(events[1]["sole_sealing_trigger"])
        self.assertTrue(events[1]["fixed_fallback_coevent"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["fixed_fallback_triggered"])
        self.assertTrue(decision["fixed_fallback_r447_triggered"])
        self.assertTrue(decision["new_K_maximum_triggered"])
        self.assertTrue(decision["new_K_maximum_r447_triggered"])
        self.assertFalse(decision["fixed_fallback_is_sole_sealing_trigger"])
        self.assertFalse(decision["new_K_maximum_is_sole_sealing_trigger"])
        self.assertTrue(decision["fixed_fallback_and_new_K_are_coevents"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])
        self.assertFalse(decision["public_model_triggered"])

    def test_four_window_chronology_and_exact_new_maximum(self) -> None:
        windows = self.capsule["windows"]
        expected = {
            "block_416_423": (
                2.3681018782407,
                "346292486512324297953280/61750759603190539348793",
            ),
            "block_424_431": (
                2.37151353520703,
                "59911811294987158760243200/10652737716573268860450329",
            ),
            "block_432_439": (
                2.34500330904272,
                "500229263855069959383040/90966644469772296872373",
            ),
            "block_440_447": (
                2.463399808900144,
                "255181887777173288960/42051359329170343059",
            ),
        }
        for name, (score, squared) in expected.items():
            with self.subTest(window=name):
                self.assertEqual(windows[name]["relative"]["K"], score)
                self.assertEqual(
                    windows[name]["relative"]["K_squared"]["fraction"],
                    squared,
                )
                self.assertEqual(windows[name]["routing_state"], "GREEN")
                self.assertTrue(windows[name]["qualifies"])
        for name in tuple(expected)[:-1]:
            self.assertLessEqual(
                Fraction(windows[name]["relative"]["K_squared"]["fraction"]),
                g.RETAINED_K_MAXIMUM_SQUARED,
            )
        self.assertGreater(
            Fraction(windows["block_440_447"]["relative"]["K_squared"]["fraction"]),
            g.RETAINED_K_MAXIMUM_SQUARED,
        )
        trajectory = self.capsule["trajectory"]
        self.assertEqual(
            trajectory["K_squared_delta_from_r415_maximum"]["fraction"],
            "772065475875505743970157557760/3156560154325162990572321723231",
        )
        self.assertEqual(
            trajectory["first_strict_new_K_window_since_r415"],
            "440..447",
        )
        self.assertEqual(
            trajectory["resulting_pinned_K_maximum"],
            2.463399808900144,
        )

    def test_exact_stable_and_event_boundaries(self) -> None:
        stable = self.capsule["source"]["stable_snapshots"]
        expected = {
            "r423": (665_452, 271_988, 763_554, 763_570),
            "r431": (678_004, 277_124, 777_986, 778_002),
            "r439": (690_556, 282_260, 792_420, 792_436),
        }
        for name, values in expected.items():
            with self.subTest(snapshot=name):
                live_bytes, ack_bytes, projection_bytes, boundary = values
                self.assertEqual(stable[name]["LIVE_prefix"]["bytes"], live_bytes)
                self.assertEqual(stable[name]["ACK_prefix"]["bytes"], ack_bytes)
                self.assertEqual(
                    stable[name]["checkpoint_projection"]["bytes"],
                    projection_bytes,
                )
                self.assertEqual(
                    stable[name]["checkpoint_projection"]["raw_event_boundary_bytes"],
                    boundary,
                )
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(provenance["receipt447"]["line_bytes"], 1_569)
        self.assertEqual(
            provenance["receipt447"]["line_sha256"],
            "4bd35326d57961c1ab063b360d40a58f92809b49c266a9874581e0b2f3b9ee71",
        )
        self.assertEqual(provenance["ACK447_selector_generation"], 2_146)
        checkpoint = provenance["checkpoint_projection"]
        self.assertEqual(checkpoint["attempts"], 448)
        self.assertEqual(checkpoint["bytes"], 806_858)
        self.assertEqual(checkpoint["raw_event_boundary_bytes"], 806_874)
        self.assertEqual(
            checkpoint["sha256"],
            "af95b6d184497f01d1c1c57ed59cc30b32794b87dfb800cc9198c13cfb0cfec2",
        )
        raw_prefix = provenance["checkpoint_raw_prefix"]
        self.assertFalse(raw_prefix["whole_prefix_sha256_claimed"])
        self.assertEqual(raw_prefix["ends_exactly_after_attempt"], 447)

    def test_final_prefix_blocks_and_recorded_time_are_exact(self) -> None:
        source = self.capsule["source"]
        self.assertEqual(source["prefix"]["bytes"], 703_109)
        self.assertEqual(source["prefix"]["lines"], 449)
        self.assertEqual(
            source["prefix"]["sha256"],
            "26976f6a0a97c137aac397bcd0997b3d9aa2efee50f7c81cb9d67b437352a8b9",
        )
        self.assertEqual(source["ACK_block_440_447"]["bytes"], 5_136)
        self.assertEqual(
            source["ACK_block_440_447"]["sha256"],
            "c8e04767572be123310691b15945b8daeec99b80cd7d2f8691d9a6302d85edbe",
        )
        self.assertEqual(source["block_440_447"]["bytes"], 12_553)
        self.assertEqual(
            source["block_440_447"]["sha256"],
            "7bf77cb3b19ecc86a18cd588720d11939ed85e8453cca94f0b8f2aeb1ec4b65f",
        )
        self.assertEqual(
            self.capsule["recorded_at"],
            "2026-07-23T11:00:03+02:00",
        )

    def test_exact_24_call_and_ack_accounting(self) -> None:
        contract = self.capsule["source"]["pread_accounting"]
        fixture = contract["ordered_full_pread_fixture"]
        self.assertEqual(len(fixture), 24)
        self.assertEqual(
            fixture[-2],
            {"ordinal": 23, "stream": "LIVE", "bytes": 703_109, "offset": 0},
        )
        self.assertEqual(
            fixture[-1], {"ordinal": 24, "stream": "ACK", "bytes": 287_396, "offset": 0}
        )
        full = contract["full_O1C0196_replay"]
        self.assertEqual(full["calls"], 24)
        self.assertEqual(full["LIVE"], {"calls": 12, "bytes": 5_864_323})
        self.assertEqual(full["ACK"], {"calls": 12, "bytes": 2_395_872})
        self.assertEqual(full["combined_bytes"], 8_260_195)
        ack = contract["ACK_validation"]
        self.assertEqual(ack["parent_occurrences"], 3_288)
        self.assertEqual(ack["current_occurrences"], 448)
        self.assertEqual(ack["full_occurrences"], 3_736)
        self.assertEqual(ack["unique_sequences"], 448)

    def test_next_fallback_is_r479_and_no_action_is_authorized(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 479)
        self.assertTrue(policy["same_PID_continues_absent_native_terminal"])
        self.assertTrue(policy["no_background_process_created"])
        self.assertFalse(policy["PID_or_process_state_changed"])
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertFalse(provenance["PID_manifest_accessed"])
        self.assertIn("no PID-manifest read", provenance["access_mode"])
        assert_no_process_authority(self, self.capsule)

    def test_build_uses_only_three_exact_current_boundary_preads(self) -> None:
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
                side_effect=AssertionError("build attempted a process signal"),
            ),
        ):
            regenerated = g.build_capsule()
        self.assertEqual(regenerated, self.capsule)
        self.assertEqual(
            observed,
            [
                (g.LIVE, 703_109, 0),
                (g.ACKS, 287_396, 0),
                (g.CHECKPOINT, 806_874, 0),
            ],
        )
        self.assertNotIn(g.PID_MANIFEST, [path for path, _, _ in observed])


class ProjectionAndSafetyTests(unittest.TestCase):
    def test_projection_excludes_later_attempts_and_top_level_state(self) -> None:
        checkpoint = checkpoint_fixture()
        _, projection = g.checkpoint_projection(checkpoint, 2)
        changed = checkpoint_fixture()
        changed["attempts"][2]["status"] = True
        changed["attempts"][2]["marker"] = "changed-after-boundary"
        changed["later_state"] = {"changed": True}
        _, changed_projection = g.checkpoint_projection(changed, 2)
        self.assertEqual(projection, changed_projection)
        projected = json.loads(projection)
        self.assertEqual(len(projected["attempts"]), 2)
        self.assertNotIn("later_state", projected)

    def test_exact_raw_boundary_and_padding_before_attempt_regression(self) -> None:
        checkpoint = checkpoint_fixture()
        raw = g.canonical_bytes(checkpoint)
        target = g.canonical_bytes(checkpoint["attempts"][1]).removesuffix(b"\n")
        boundary = raw.find(target) + len(target)
        g.validate_raw_attempt_boundary(raw, checkpoint, 2, boundary)
        self.assertEqual(raw[boundary : boundary + 1], b",")

        padded = checkpoint_fixture()
        padded["a_padding_before_attempts"] = "shifts raw offset"
        _, original_projection = g.checkpoint_projection(checkpoint, 2)
        _, padded_projection = g.checkpoint_projection(padded, 2)
        self.assertEqual(original_projection, padded_projection)
        with self.assertRaisesRegex(g.ScaffoldError, "raw attempt boundary"):
            g.validate_raw_attempt_boundary(
                g.canonical_bytes(padded),
                padded,
                2,
                boundary,
            )

    def test_bool_is_rejected_on_projection_and_raw_boundary_paths(self) -> None:
        checkpoint = checkpoint_fixture()
        checkpoint["attempts"][1]["status"] = True
        with self.assertRaisesRegex(g.ScaffoldError, "not an integer"):
            g.checkpoint_projection(checkpoint, 2)
        raw = g.canonical_bytes(checkpoint)
        target = g.canonical_bytes(checkpoint["attempts"][1]).removesuffix(b"\n")
        boundary = raw.find(target) + len(target)
        with self.assertRaisesRegex(g.ScaffoldError, "not an integer"):
            g.validate_raw_attempt_boundary(raw, checkpoint, 2, boundary)
        with self.assertRaisesRegex(g.ScaffoldError, "not an integer"):
            g.expected_full_pread_calls(True, 1)

    def test_strict_json_rejects_recursive_duplicates_and_nonfinite(self) -> None:
        invalid = (
            b'{"outer":{"key":1,"key":2}}',
            b'{"array":[{"key":1,"key":2}]}',
            b'{"value":NaN}',
            b'{"value":Infinity}',
            b'{"value":-Infinity}',
        )
        for payload in invalid:
            with self.subTest(payload=payload):
                with self.assertRaisesRegex(g.ScaffoldError, "strict JSON"):
                    g.strict_json(payload, "test payload")

    def test_atomic_create_is_immutable_and_refuses_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            payload = b'{"sealed":true}\n'
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(g.ScaffoldError):
                g.atomic_create(path, payload)


if __name__ == "__main__":
    unittest.main()
