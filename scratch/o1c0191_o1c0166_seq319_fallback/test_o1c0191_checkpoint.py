from __future__ import annotations

import json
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
            capsule, capsule_raw, generator_raw, _, identity = (
                g.validate_parent_artifacts()
            )
        self.assertEqual(capsule["attempt_id"], "O1C-0190")
        self.assertEqual(identity["source_commit"], g.O1C0190_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"], g.O1C0190_DIRECT_PARENT_COMMIT
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0190_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0190_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0190_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0190_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 22101)
        self.assertEqual(len(generator_raw), 55893)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0190_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0190_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0190_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0190_GENERATOR, "test parent generator", require_0444=False
        )
        parent = g.load_parent_module(generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator, parent)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x", parent)

    def test_missing_parent_pin_fails_before_any_IO(self) -> None:
        with mock.patch.dict(
            g.COMMITTED_O1C0190_PINS,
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
                    Path,
                    "exists",
                    side_effect=AssertionError("unsealable path inspected a result"),
                ),
            ):
                with self.assertRaisesRegex(
                    g.UnsealablePlaceholder,
                    "1 committed O1C-0190 parent pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_parent_artifacts()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_natural_r319_sources(object())
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(status["state"], "UNSEALABLE_COMMITTED_O1C0190_PINS_MISSING")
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
        ):
            status = g.status_document()
        self.assertEqual(
            status["state"],
            "COMMITTED_PARENT_RESOLVED_R319_READY_FOR_WRITE_OR_VERIFY",
        )
        self.assertEqual(status["unresolved_parent_count"], 0)
        self.assertFalse(status["result_filesystem_state_inspected"])
        self.assertFalse(status["LIVE_ACK_checkpoint_PID_or_process_access_by_status"])

    def test_natural_pins_and_fourteen_call_accounting_are_exact(self) -> None:
        self.assertEqual(g.pin("LIVE", "prefix_bytes"), 502270)
        self.assertEqual(g.pin("LIVE", "prefix_lines"), 321)
        self.assertEqual(g.pin("ACK", "prefix_bytes"), 205220)
        self.assertEqual(g.pin("ACK", "prefix_lines"), 320)
        self.assertEqual(g.pin("checkpoint", "projection_bytes"), 575916)
        self.assertEqual(g.PARENT_TOTAL_PREAD_BYTES, 3113140)
        self.assertEqual(g.PARENT_ACK_VALIDATION_OCCURRENCES, 1408)
        contract = g.mapping(
            g.pread_contract_document()["full_O1C0191_regeneration"],
            "test full contract",
        )
        self.assertEqual(contract["calls"], 14)
        self.assertEqual(contract["LIVE"], {"calls": 7, "bytes": 2712794})
        self.assertEqual(contract["ACK"], {"calls": 7, "bytes": 1107836})
        self.assertEqual(contract["combined_bytes"], 3820630)

    def test_atomic_create_is_0444_and_no_replace(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capsule.json"
            payload = b'{"ok":true}\n'
            g.atomic_create(path, payload)
            self.assertEqual(path.read_bytes(), payload)
            self.assertEqual(path.stat().st_mode & 0o777, 0o444)
            with self.assertRaises(g.CheckpointError):
                g.atomic_create(path, payload)

    def test_symlink_evidence_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            link = Path(directory) / "link"
            target.write_bytes(b"x")
            link.symlink_to(target)
            with self.assertRaises(g.CheckpointError):
                g.regular_bytes(link, "symlink", require_0444=False)

    def test_strict_json_preserves_nonfinite_rejection(self) -> None:
        for token in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(token=token):
                with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                    g.strict_json(b'{"value":' + token + b"}", "test payload")


class NaturalR319Tests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_fixed_fallback_is_the_sole_sealing_trigger(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R319_FIXED_FALLBACK",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["trigger"], "FIXED_FALLBACK_SEQUENCE")
        self.assertTrue(events[0]["sole_sealing_trigger"])
        self.assertFalse(events[0]["terminal_or_SAT_coevent"])
        self.assertFalse(events[0]["new_K_maximum_coevent"])
        self.assertEqual(events[1]["classification"], "REPEAT_GREEN_DESCRIPTIVE_ONLY")
        self.assertFalse(events[1]["sealing_trigger"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["fixed_fallback_r319_triggered"])
        self.assertTrue(decision["fixed_fallback_is_sole_sealing_trigger"])
        self.assertFalse(decision["new_K_maximum_r319_triggered"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])

    def test_exact_r319_score_and_nonadjacent_repeat_GREEN(self) -> None:
        windows = self.capsule["windows"]
        score304 = windows["block_304_311"]
        score312 = windows["block_312_319"]
        self.assertFalse(score304["qualifies"])
        self.assertEqual(score304["routing_state"], "NOT_GREEN")
        self.assertTrue(score312["qualifies"])
        self.assertEqual(score312["routing_state"], "GREEN")
        self.assertEqual(
            score312["relative"]["K_squared"]["fraction"],
            "269354821551143177820250/53066710218926868582477",
        )
        self.assertEqual(score312["relative"]["K"], 2.252948656187314)
        self.assertEqual(score312["relative"]["K_float_hex"], "0x1.20609f1ef2220p+1")
        self.assertEqual(len(g.canonical_bytes(score312)), 1201)
        self.assertEqual(
            g.sha256_bytes(g.canonical_bytes(score312)),
            "89573cec1fa451fdfe4bc13de7ee3c67f234b173e178a5fd4e83664ed42c1869",
        )
        observation = self.capsule["repeat_GREEN_observation"]
        self.assertTrue(observation["repeat_GREEN"])
        self.assertFalse(observation["adjacent_double_GREEN"])
        self.assertEqual(observation["outcome"], "REPEAT_GREEN_DESCRIPTIVE_ONLY")
        self.assertFalse(
            self.capsule["decision"]["adjacent_double_GREEN_breadcrumb_observed"]
        )

    def test_nested_r311_and_r319_boundaries_are_exact(self) -> None:
        nested = self.capsule["source"]["nested_r311_prefix"]
        self.assertEqual(
            nested["LIVE"],
            {
                "bytes": 489718,
                "line_count": 313,
                "sha256": (
                    "5d554c0588f5259c06af52bfb926c98422c9d6b2dc968396aa72cb1ce97a0050"
                ),
            },
        )
        self.assertEqual(nested["ACK"]["bytes"], 200084)
        self.assertEqual(nested["checkpoint"]["attempts"], 312)
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(provenance["receipt319"]["line_bytes"], 1569)
        self.assertEqual(provenance["ACK311_selector_generation"], 2010)
        self.assertEqual(provenance["ACK319_selector_generation"], 2018)
        projection = provenance["checkpoint_projection"]
        self.assertEqual(projection["attempts"], 320)
        self.assertEqual(projection["bytes"], 575916)
        self.assertEqual(
            projection["sha256"],
            "5ce29e0125071ac3ee89ff0ac2361feb451aca820e2173e0f667c8f498817c04",
        )

    def test_no_new_max_and_next_fallback_is_r351(self) -> None:
        trajectory = self.capsule["trajectory"]
        self.assertFalse(trajectory["new_K_maximum_through_r319"])
        delta = trajectory["block_312_319_K_squared_delta_from_r247_maximum"]
        self.assertEqual(
            delta["fraction"],
            "-1134360877014129101876754850250/1982625307422616518183054614523",
        )
        self.assertLess(delta["decimal"], 0)
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 351)
        self.assertTrue(policy["same_PID_continues_absent_native_terminal"])

    def test_full_build_uses_exact_fourteen_path_size_offset_preads(self) -> None:
        real_open = os.open
        real_pread = os.pread
        descriptor_paths: dict[int, Path] = {}
        observed: list[tuple[Path, int, int]] = []

        def tracked_open(path: os.PathLike[str] | str, flags: int, *args: Any) -> int:
            descriptor = real_open(path, flags, *args)
            descriptor_paths[descriptor] = Path(path).resolve()
            return descriptor

        def tracked_pread(descriptor: int, size: int, offset: int) -> bytes:
            observed.append((descriptor_paths[descriptor], size, offset))
            return real_pread(descriptor, size, offset)

        with (
            mock.patch.object(g.os, "open", side_effect=tracked_open),
            mock.patch.object(g.os, "pread", side_effect=tracked_pread),
        ):
            rebuilt = g.build_capsule()
        self.assertEqual(rebuilt, self.capsule)
        self.assertEqual(observed, list(g.expected_full_pread_calls()))

    def test_full_ACK_and_byte_accounting_are_exact(self) -> None:
        resources = self.capsule["timing_and_resources"]
        self.assertEqual(resources["full_regeneration_pread_calls"], 14)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 2712794)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 1107836)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 3820630)
        claims = self.capsule["claim_boundary"]
        self.assertEqual(claims["unique_ACK_sequences_covered"], 320)
        self.assertEqual(claims["nested_parent_ACK_validation_occurrences"], 1408)
        self.assertEqual(claims["current_layer_ACK_validation_occurrences"], 320)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 1728)

    def test_later_checkpoint_attempt_is_excluded_from_projection(self) -> None:
        parent = g.load_o1c0190()[1]
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["attempts"].append({"ignored_after_r319": True})
        modified = json.dumps(checkpoint, sort_keys=True).encode()

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return modified
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            natural = g.validate_natural_r319_sources(parent)
        projection = cast(dict[str, Any], natural["checkpoint_projection"])
        self.assertEqual(projection["attempts"], 320)
        self.assertEqual(projection["bytes"], 575916)

    def test_malformed_whole_checkpoint_fails_closed(self) -> None:
        parent = g.load_o1c0190()[1]
        original_regular_bytes = g.regular_bytes

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return b'{"attempts":['
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                g.validate_natural_r319_sources(parent)

    def test_duplicate_attempt_index_in_checkpoint_fails_closed(self) -> None:
        parent = g.load_o1c0190()[1]
        original_regular_bytes = g.regular_bytes
        checkpoint = original_regular_bytes(
            g.CHECKPOINT, "test checkpoint", require_0444=True
        )
        needle = b'{"attempt_index":0,'
        self.assertEqual(checkpoint.count(needle), 1)
        modified = checkpoint.replace(
            needle,
            b'{"attempt_index":999,"attempt_index":0,',
            1,
        )

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return modified
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                g.validate_natural_r319_sources(parent)

    def test_sealed_capsule_matches_full_regeneration(self) -> None:
        self.assertEqual(
            g.verify_result(self.capsule), g.sha256_bytes(g.RESULT.read_bytes())
        )


if __name__ == "__main__":
    unittest.main()
