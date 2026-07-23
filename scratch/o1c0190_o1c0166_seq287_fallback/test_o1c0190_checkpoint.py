from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast
from unittest import mock

import generate_checkpoint as g


class ParentAndGateTests(unittest.TestCase):
    def test_committed_parent_commit_tree_blob_SHA_and_payload_are_exact(self) -> None:
        with mock.patch.object(
            g.os,
            "pread",
            side_effect=AssertionError("artifact pinning must not pread evidence"),
        ):
            capsule, capsule_raw, generator_raw, identity = (
                g.validate_parent_artifacts()
            )
        self.assertEqual(capsule["attempt_id"], "O1C-0189")
        self.assertEqual(identity["source_commit"], g.O1C0189_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"], g.O1C0189_DIRECT_PARENT_COMMIT
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0189_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0189_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0189_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0189_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 25502)
        self.assertEqual(len(generator_raw), 88776)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0189_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0189_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0189_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0189_GENERATOR, "test parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_missing_parent_pin_fails_before_any_IO(self) -> None:
        with mock.patch.dict(
            g.COMMITTED_O1C0189_PINS,
            {"source_commit": g.UNSEALABLE},
        ):
            with (
                mock.patch.object(
                    g.os,
                    "open",
                    side_effect=AssertionError("unsealable path opened a file"),
                ),
                mock.patch.object(
                    g.os,
                    "stat",
                    side_effect=AssertionError("unsealable path stated a file"),
                ),
                mock.patch.object(
                    g.os,
                    "pread",
                    side_effect=AssertionError("unsealable path used pread"),
                ),
                mock.patch.object(
                    g.subprocess,
                    "run",
                    side_effect=AssertionError("unsealable path spawned a process"),
                ),
                mock.patch.object(
                    Path,
                    "exists",
                    side_effect=AssertionError("unsealable path inspected a result"),
                ),
            ):
                with self.assertRaisesRegex(
                    g.UnsealablePlaceholder,
                    "1 committed O1C-0189 parent pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_parent_artifacts()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_natural_r287_sources(object())
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(status["state"], "UNSEALABLE_COMMITTED_O1C0189_PINS_MISSING")
        self.assertEqual(status["unresolved_parent_count"], 1)
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_status_is_arithmetic_only(self) -> None:
        with (
            mock.patch.object(
                g.os,
                "open",
                side_effect=AssertionError("status opened a file"),
            ),
            mock.patch.object(
                g.os,
                "stat",
                side_effect=AssertionError("status stated a file"),
            ),
            mock.patch.object(
                g.os,
                "pread",
                side_effect=AssertionError("status used pread"),
            ),
            mock.patch.object(
                g.subprocess,
                "run",
                side_effect=AssertionError("status spawned a process"),
            ),
        ):
            status = g.status_document()
        self.assertEqual(
            status["state"],
            "COMMITTED_PARENT_RESOLVED_R287_READY_FOR_WRITE_OR_VERIFY",
        )
        self.assertEqual(status["unresolved_parent_count"], 0)
        self.assertFalse(status["result_filesystem_state_inspected"])
        self.assertFalse(status["LIVE_ACK_checkpoint_PID_or_process_access_by_status"])

    def test_natural_pins_and_twelve_call_accounting_are_exact(self) -> None:
        self.assertEqual(g.pin("LIVE", "prefix_bytes"), 452061)
        self.assertEqual(g.pin("LIVE", "prefix_lines"), 289)
        self.assertEqual(g.pin("ACK", "prefix_bytes"), 184676)
        self.assertEqual(g.pin("ACK", "prefix_lines"), 288)
        self.assertEqual(g.pin("checkpoint", "projection_bytes"), 518175)
        self.assertEqual(g.PARENT_LIVE_PREAD_BYTES, 1758463)
        self.assertEqual(g.PARENT_ACK_PREAD_BYTES, 717940)
        self.assertEqual(g.PARENT_TOTAL_PREAD_BYTES, 2476403)
        self.assertEqual(g.PARENT_ACK_VALIDATION_OCCURRENCES, 1120)
        contract = g.mapping(
            g.pread_contract_document()["full_O1C0190_regeneration"],
            "test full contract",
        )
        self.assertEqual(contract["calls"], 12)
        self.assertEqual(contract["LIVE"], {"calls": 6, "bytes": 2210524})
        self.assertEqual(contract["ACK"], {"calls": 6, "bytes": 902616})
        self.assertEqual(contract["combined_bytes"], 3113140)

    def test_atomic_create_is_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            payload = b'{"ok":true}\n'
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(g.CheckpointError):
                g.atomic_create(path, payload)


class NaturalR287Tests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_fixed_fallback_is_the_sole_sealing_trigger(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R287_FIXED_FALLBACK",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["trigger"], "FIXED_FALLBACK_SEQUENCE")
        self.assertTrue(events[0]["sole_sealing_trigger"])
        self.assertFalse(events[0]["terminal_or_SAT_coevent"])
        self.assertFalse(events[0]["new_K_maximum_coevent"])
        self.assertFalse(events[1]["sealing_trigger"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["fixed_fallback_r287_triggered"])
        self.assertTrue(decision["fixed_fallback_is_sole_sealing_trigger"])
        self.assertFalse(decision["new_K_maximum_r287_triggered"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])

    def test_exact_r287_score_and_adjacent_double_GREEN_breadcrumb(self) -> None:
        windows = self.capsule["windows"]
        score272 = windows["block_272_279"]
        score280 = windows["block_280_287"]
        self.assertTrue(score272["qualifies"])
        self.assertEqual(score272["routing_state"], "GREEN")
        self.assertTrue(score280["qualifies"])
        self.assertEqual(score280["routing_state"], "GREEN")
        self.assertEqual(
            score280["relative"]["K_squared"]["fraction"],
            "199485339118097760788480/39839371859827316107599",
        )
        self.assertEqual(score280["relative"]["K"], 2.2376865449562344)
        self.assertEqual(score280["relative"]["K_float_hex"], "0x1.1e6c8340a4a43p+1")
        self.assertEqual(len(g.canonical_bytes(score280)), 1200)
        self.assertEqual(
            g.sha256_bytes(g.canonical_bytes(score280)),
            "6aead31f311d1d089941049eb3822fb9578a764ca85b7ec56e04451ed08900a5",
        )
        breadcrumb = self.capsule["productive_compounding_breadcrumb"]
        self.assertTrue(breadcrumb["both_blocks_GREEN"])
        self.assertEqual(
            breadcrumb["outcome"],
            "POSITIVE_PRODUCTIVE_COMPOUNDING_BREADCRUMB_ONLY",
        )
        self.assertTrue(breadcrumb["descriptive_only"])
        self.assertFalse(breadcrumb["stop_switch_or_recovery_authorized"])

    def test_nested_r279_and_r287_boundaries_are_exact(self) -> None:
        nested = self.capsule["source"]["nested_r279_prefix"]
        self.assertEqual(
            nested["LIVE"],
            {
                "bytes": 439509,
                "line_count": 281,
                "sha256": (
                    "1006f4851783857f24d59b68f4c12d59da47111356c61cd8e6a5dd7053a587cf"
                ),
            },
        )
        self.assertEqual(nested["ACK"]["bytes"], 179540)
        self.assertEqual(nested["checkpoint"]["attempts"], 280)
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(provenance["receipt287"]["line_bytes"], 1569)
        self.assertEqual(provenance["ACK287_selector_generation"], 1986)
        projection = provenance["checkpoint_projection"]
        self.assertEqual(projection["attempts"], 288)
        self.assertEqual(projection["bytes"], 518175)
        self.assertEqual(
            projection["sha256"],
            "56050f9e6dba8915e5ef8cc83b25d7778fd8b097c1330c6ac511ff51ee43195a",
        )

    def test_no_new_max_and_next_fallback_is_r319(self) -> None:
        trajectory = self.capsule["trajectory"]
        self.assertFalse(trajectory["new_K_maximum_through_r287"])
        delta = trajectory["block_280_287_K_squared_delta_from_r247_maximum"]
        self.assertEqual(
            delta["fraction"],
            "-953624068728980410532046868480/1488438732215636497268690131401",
        )
        self.assertLess(delta["decimal"], 0)
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 319)
        self.assertTrue(policy["same_PID_continues_absent_native_terminal"])

    def test_full_build_uses_exact_twelve_path_size_offset_preads(self) -> None:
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
        self.assertEqual(observed, list(g.expected_full_pread_calls()))

    def test_full_ACK_and_byte_accounting_are_exact(self) -> None:
        resources = self.capsule["timing_and_resources"]
        claims = self.capsule["claim_boundary"]
        self.assertEqual(resources["full_regeneration_pread_calls"], 12)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 2210524)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 902616)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 3113140)
        self.assertEqual(claims["unique_ACK_sequences_covered"], 288)
        self.assertEqual(claims["nested_parent_ACK_validation_occurrences"], 1120)
        self.assertEqual(claims["current_layer_ACK_validation_occurrences"], 288)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 1408)

    def test_sealed_capsule_matches_full_regeneration(self) -> None:
        regenerated = g.build_capsule()
        self.assertEqual(
            g.verify_result(regenerated), g.sha256_bytes(g.RESULT.read_bytes())
        )


if __name__ == "__main__":
    unittest.main()
