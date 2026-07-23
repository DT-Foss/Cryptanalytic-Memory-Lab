from __future__ import annotations

import copy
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
                "stop_or_switch_authorized",
            }:
                test.assertIs(item, False, key)
            if key == "no_background_process_created":
                test.assertIs(item, True, key)
            assert_no_action(test, item)
    elif isinstance(value, list):
        for item in value:
            assert_no_action(test, item)


class ParentAndStatusTests(unittest.TestCase):
    def test_committed_O1C0198_git_parent_is_exact(self) -> None:
        with mock.patch.object(
            g.os,
            "pread",
            side_effect=AssertionError("parent validation read live evidence"),
        ):
            capsule, capsule_raw, generator_raw, identity = (
                g.validate_parent_artifacts()
            )
        self.assertEqual(capsule["attempt_id"], "O1C-0198")
        self.assertEqual(identity["source_commit"], g.O1C0198_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"],
            g.O1C0198_DIRECT_PARENT_COMMIT,
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0198_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0198_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0198_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0198_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 24_014)
        self.assertEqual(len(generator_raw), 62_394)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0198_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0198_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0198_CAPSULE,
            "parent capsule",
            require_0444=True,
        )
        generator = g.regular_bytes(
            g.O1C0198_GENERATOR,
            "parent generator",
            require_0444=False,
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_parent_semantic_contract_rejects_boolean_integer(self) -> None:
        capsule = g.strict_json(
            g.regular_bytes(
                g.O1C0198_CAPSULE,
                "parent capsule",
                require_0444=True,
            ),
            "parent capsule",
        )
        changed = copy.deepcopy(capsule)
        changed["next_sparse_observation"]["fixed_fallback_sequence"] = True
        with self.assertRaisesRegex(g.CheckpointError, "not an integer"):
            g.validate_parent_capsule_contract(changed)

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
            "COMMITTED_PARENT_AND_R479_FALLBACK_READY_TO_SEAL",
        )
        self.assertEqual(status["event_sequence"], 479)
        self.assertEqual(status["next_fixed_fallback_sequence"], 511)
        self.assertEqual(status["next_fixed_or_terminal_sequence"], 511)
        self.assertTrue(status["event_pins_resolved"])
        self.assertFalse(status["strict_K_coevent_selected"])
        self.assertFalse(status["result_filesystem_state_inspected"])
        assert_no_action(self, status)


class R479CapsuleTests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_r479_fixed_fallback_is_the_sole_event(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R479_FIXED_FALLBACK",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["trigger"], "FIXED_FALLBACK_SEQUENCE")
        self.assertEqual(events[0]["receipt_horizon"], 479)
        self.assertTrue(events[0]["sole_sealing_trigger"])
        self.assertFalse(events[0]["new_K_maximum_coevent"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["fixed_fallback_r479_triggered"])
        self.assertTrue(decision["fixed_fallback_is_mandatory"])
        self.assertFalse(decision["strict_new_K_maximum"])
        self.assertFalse(decision["new_K_maximum_r479_triggered"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])
        self.assertFalse(decision["public_model_triggered"])

    def test_r471_and_r479_remain_below_retained_r463_K(self) -> None:
        windows = self.capsule["windows"]
        stable = Fraction(windows["block_464_471"]["relative"]["K_squared"]["fraction"])
        event = Fraction(windows["block_472_479"]["relative"]["K_squared"]["fraction"])
        self.assertEqual(stable, g.R471_K_SQUARED)
        self.assertEqual(event, g.R479_K_SQUARED)
        self.assertLess(stable, g.RETAINED_R463_K_SQUARED)
        self.assertLess(event, g.RETAINED_R463_K_SQUARED)
        trajectory = self.capsule["trajectory"]
        self.assertEqual(
            trajectory["r479_K_squared_delta_from_retained_r463"]["fraction"],
            ("-315623728869013992867350987776/634545513066060949025004773643"),
        )
        self.assertTrue(trajectory["no_strict_new_K_window_after_r463_through_r479"])
        self.assertEqual(
            trajectory["resulting_pinned_K_maximum"],
            g.RETAINED_R463_K,
        )

    def test_event_score_and_boundaries_are_exact(self) -> None:
        source = self.capsule["source"]
        self.assertEqual(source["prefix"]["bytes"], 753_317)
        self.assertEqual(source["prefix"]["lines"], 481)
        self.assertEqual(
            source["prefix"]["sha256"],
            "4243afaf0edfc3f3bf005938cc9397973a68934272cac486ca137b0c22f7b208",
        )
        self.assertEqual(source["block_472_479"]["bytes"], 12_552)
        self.assertEqual(
            source["block_472_479"]["sha256"],
            "dd97bced436b0d19eeb31edb600eb9b99962460839976a2044bdcd4839fbb969",
        )
        self.assertEqual(source["ACK_block_472_479"]["bytes"], 5_136)
        self.assertEqual(
            source["ACK_block_472_479"]["sha256"],
            "8b933fd502ab3e1a3351f66ff904a49bf2c35b0cbc35bfd7c87ba0c396d92450",
        )
        score = self.capsule["windows"]["block_472_479"]
        self.assertEqual(
            score["relative"]["K_squared"]["fraction"],
            "51900083681538197504/8807770187732160543",
        )
        self.assertEqual(score["relative"]["K"], 2.4274541842779676)
        self.assertEqual(score["relative"]["K_float_hex"], "0x1.36b6d1970190bp+1")
        self.assertEqual(score["routing_state"], "GREEN")
        self.assertTrue(score["qualifies"])

    def test_stable_r471_boundaries_are_exact(self) -> None:
        stable = self.capsule["source"]["stable_r471"]
        self.assertEqual(stable["LIVE_prefix"]["bytes"], 740_765)
        self.assertEqual(stable["ACK_prefix"]["bytes"], 302_804)
        self.assertEqual(stable["checkpoint_projection"]["bytes"], 850_152)
        self.assertEqual(
            stable["checkpoint_projection"]["raw_event_boundary_bytes"],
            850_168,
        )
        self.assertEqual(
            stable["receipt"]["line_sha256"],
            "7858373f6a2f70685efc638c9dcf9b889c944f891c08510ee9c3f84e7e91d1b6",
        )
        self.assertEqual(stable["ACK_selector_generation"], 2_170)

    def test_receipt_ACK_and_checkpoint_boundaries_are_exact(self) -> None:
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(provenance["receipt479"]["line_bytes"], 1_569)
        self.assertEqual(
            provenance["receipt479"]["line_sha256"],
            "a48d9a452df8e3fbf54c772745ea414f2d364f07b4966ab55e9f1c9f62eea4ee",
        )
        self.assertEqual(provenance["ACK479_selector_generation"], 2_178)
        self.assertEqual(self.capsule["recorded_at"], "2026-07-23T11:47:33+02:00")
        self.assertEqual(
            self.capsule["ACK_prefix_sha256"],
            "1a6f19aebf2e9530aa32e7a62c6fc1b64c6063b75c9a25aafedc5dffdc0185de",
        )
        checkpoint = provenance["checkpoint_projection"]
        self.assertEqual(checkpoint["attempts"], 480)
        self.assertEqual(checkpoint["bytes"], 864_586)
        self.assertEqual(checkpoint["raw_event_boundary_bytes"], 864_602)
        self.assertEqual(
            checkpoint["sha256"],
            "5268aae7289f0c7ded9f7f78e3e35b0673dce73026c9939344e747fec5d10795",
        )

    def test_exact_28_pread_and_4680_ACK_accounting(self) -> None:
        contract = self.capsule["source"]["pread_accounting"]
        fixture = contract["ordered_full_pread_fixture"]
        self.assertEqual(len(fixture), 28)
        self.assertEqual(
            fixture[-2],
            {"ordinal": 27, "stream": "LIVE", "bytes": 753_317, "offset": 0},
        )
        self.assertEqual(
            fixture[-1],
            {"ordinal": 28, "stream": "ACK", "bytes": 307_940, "offset": 0},
        )
        full = contract["full_O1C0199_replay"]
        self.assertEqual(full["calls"], 28)
        self.assertEqual(full["LIVE"], {"calls": 14, "bytes": 7_345_853})
        self.assertEqual(full["ACK"], {"calls": 14, "bytes": 3_001_480})
        self.assertEqual(full["combined_bytes"], 10_347_333)
        ack = contract["ACK_validation"]
        self.assertEqual(ack["full_occurrences"], 4_680)
        self.assertEqual(ack["unique_sequences"], 480)
        checkpoint = contract["checkpoint_boundary_pread"]
        self.assertFalse(checkpoint["included_in_LIVE_ACK_call_count"])
        self.assertEqual(checkpoint["bytes"], 864_602)

    def test_no_action_and_next_r511_is_retained(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 511)
        self.assertEqual(policy["fixed_or_terminal_sequence"], 511)
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertFalse(provenance["PID_manifest_accessed"])
        assert_no_action(self, self.capsule)

    def test_build_uses_only_exact_r479_boundary_preads(self) -> None:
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
                create=True,
            ),
        ):
            regenerated = g.build_capsule()
        self.assertEqual(regenerated, self.capsule)
        self.assertEqual(
            observed,
            [
                (g.LIVE, 753_317, 0),
                (g.ACKS, 307_940, 0),
                (g.CHECKPOINT, 864_602, 0),
            ],
        )
        self.assertNotIn(g.PID_MANIFEST, [path for path, _, _ in observed])


class BranchAndBoundarySafetyTests(unittest.TestCase):
    def test_optional_K_branch_remains_defined_but_unselected(self) -> None:
        outcome = cast(
            dict[str, Any],
            g.validate_chronology(
                g.R471_K_SQUARED,
                g.RETAINED_R463_K_SQUARED + Fraction(1, 10**30),
            ),
        )
        self.assertEqual(
            outcome["classification"],
            ("IMMUTABLE_ZERO_SCIENCE_R479_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT"),
        )
        self.assertEqual(len(outcome["classification_events"]), 2)
        self.assertTrue(outcome["decision"]["fixed_fallback_r479_triggered"])
        self.assertTrue(outcome["decision"]["new_K_maximum_r479_triggered"])
        self.assertEqual(
            outcome["next_sparse_observation"]["fixed_fallback_sequence"],
            511,
        )
        self.assertEqual(
            outcome["next_sparse_observation"]["fixed_or_terminal_sequence"],
            511,
        )
        assert_no_action(self, outcome)

    def test_branch_and_chronology_reject_boolean_inputs(self) -> None:
        with self.assertRaisesRegex(g.CheckpointError, "not a boolean"):
            g.branch_outcome(1)  # type: ignore[arg-type]
        with self.assertRaisesRegex(g.CheckpointError, "exact fractions"):
            g.validate_chronology(True, Fraction(1))  # type: ignore[arg-type]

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
