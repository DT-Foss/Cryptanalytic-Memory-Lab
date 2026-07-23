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
        self.assertEqual(capsule["attempt_id"], "O1C-0191")
        self.assertEqual(identity["source_commit"], g.O1C0191_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"], g.O1C0191_DIRECT_PARENT_COMMIT
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0191_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0191_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0191_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0191_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 22615)
        self.assertEqual(len(generator_raw), 53693)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0191_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0191_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0191_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0191_GENERATOR, "test parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_missing_parent_pin_fails_before_any_IO(self) -> None:
        with mock.patch.dict(
            g.COMMITTED_O1C0191_PINS,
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
                    "pread",
                    side_effect=AssertionError("unsealable path used pread"),
                ),
                mock.patch.object(
                    g.subprocess,
                    "run",
                    side_effect=AssertionError("unsealable path invoked git"),
                ),
                mock.patch.object(
                    Path,
                    "exists",
                    side_effect=AssertionError("unsealable path inspected a result"),
                ),
            ):
                with self.assertRaisesRegex(
                    g.UnsealablePlaceholder,
                    "1 committed O1C-0191 parent pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_parent_artifacts()
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(status["state"], "UNSEALABLE_COMMITTED_O1C0191_PINS_MISSING")
        self.assertEqual(status["unresolved_parent_count"], 1)
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_r351_placeholder_fails_before_parent_or_evidence_IO(self) -> None:
        receipt_pins = cast(dict[str, Any], g.R351_EVENT_PINS["receipt"])
        with mock.patch.dict(
            receipt_pins,
            {"line_sha256": g.UNSEALABLE},
        ):
            with (
                mock.patch.object(
                    g.os,
                    "open",
                    side_effect=AssertionError("unsealable path opened a file"),
                ),
                mock.patch.object(
                    g.os,
                    "pread",
                    side_effect=AssertionError("unsealable path used pread"),
                ),
                mock.patch.object(
                    g.subprocess,
                    "run",
                    side_effect=AssertionError("unsealable path invoked git"),
                ),
                mock.patch.object(
                    g,
                    "load_parent_module",
                    side_effect=AssertionError("unsealable path loaded parent"),
                ),
                mock.patch.object(
                    Path,
                    "exists",
                    side_effect=AssertionError("unsealable path inspected result"),
                ),
            ):
                with self.assertRaisesRegex(
                    g.UnsealablePlaceholder,
                    "1 natural r351 event pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_natural_r351_sources(object())
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(
            status["unresolved_r351_event_fields"],
            ["R351_EVENT_PINS.receipt.line_sha256"],
        )
        self.assertFalse(status["LIVE_ACK_checkpoint_PID_or_process_access_by_status"])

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
            "COMMITTED_PARENT_AND_R351_EVENT_RESOLVED_READY_TO_SEAL",
        )
        self.assertEqual(status["unresolved_parent_count"], 0)
        self.assertEqual(status["unresolved_r351_event_count"], 0)
        self.assertTrue(status["stable_r343_pins_complete"])
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_sixteen_call_accounting_is_exact(self) -> None:
        contract = g.mapping(
            g.pread_contract_document(),
            "test contract",
        )
        full = g.mapping(contract["full_O1C0192_regeneration"], "full contract")
        self.assertEqual(full["calls"], 16)
        self.assertEqual(full["LIVE"], {"calls": 8, "bytes": 3265274})
        self.assertEqual(full["ACK"], {"calls": 8, "bytes": 1333600})
        self.assertEqual(full["combined_bytes"], 4598874)
        calls = g.expected_full_pread_calls()
        self.assertEqual(len(calls), 16)
        self.assertEqual(calls[-2], (g.LIVE.resolve(), 552480, 0))
        self.assertEqual(calls[-1], (g.ACKS.resolve(), 225764, 0))
        self.assertEqual(g.FINAL_ACK_VALIDATION_OCCURRENCES, 2080)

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
                with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                    g.strict_json(payload, "test payload")


class NaturalR351Tests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_fixed_fallback_is_sole_and_double_GREEN_is_descriptive(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R351_FIXED_FALLBACK",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["trigger"], "FIXED_FALLBACK_SEQUENCE")
        self.assertTrue(events[0]["sole_sealing_trigger"])
        self.assertFalse(events[0]["terminal_or_SAT_coevent"])
        self.assertFalse(events[0]["new_K_maximum_coevent"])
        self.assertEqual(
            events[1]["classification"],
            "ADJACENT_DOUBLE_GREEN_BREADCRUMB_DESCRIPTIVE_ONLY",
        )
        self.assertFalse(events[1]["sealing_trigger"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["fixed_fallback_r351_triggered"])
        self.assertTrue(decision["fixed_fallback_is_sole_sealing_trigger"])
        self.assertTrue(decision["repeat_GREEN_observed"])
        self.assertTrue(decision["adjacent_double_GREEN_breadcrumb_observed"])
        self.assertFalse(decision["new_K_maximum_r351_triggered"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])

    def test_exact_r343_and_r351_scores_are_below_maximum(self) -> None:
        windows = self.capsule["windows"]
        score336 = windows["block_336_343"]
        score344 = windows["block_344_351"]
        self.assertTrue(score336["qualifies"])
        self.assertEqual(score336["relative"]["K"], 2.167950473686391)
        self.assertTrue(score344["qualifies"])
        self.assertEqual(score344["routing_state"], "GREEN")
        self.assertEqual(
            score344["relative"]["K_squared"]["fraction"],
            "36397841278599115571200/7960892025996236671817",
        )
        self.assertEqual(score344["relative"]["K"], 2.1382424469109433)
        self.assertEqual(score344["relative"]["K_float_hex"], "0x1.11b1edb23364fp+1")
        self.assertEqual(len(g.canonical_bytes(score344)), 1185)
        self.assertEqual(
            g.sha256_bytes(g.canonical_bytes(score344)),
            "f106f9a15149448547bce630e1682dec4789d4de921136220302c1e806f3fd21",
        )
        trajectory = self.capsule["trajectory"]
        self.assertFalse(trajectory["new_K_maximum_through_r351"])
        self.assertEqual(
            trajectory["block_344_351_K_squared_delta_from_r247_maximum"]["fraction"],
            "-10322130730295827385305395200/9594415452333979751597363393",
        )

    def test_nested_r343_and_r351_boundaries_are_exact(self) -> None:
        nested = self.capsule["source"]["nested_r343_prefix"]
        self.assertEqual(nested["LIVE"]["bytes"], 539927)
        self.assertEqual(nested["LIVE"]["lines"], 345)
        self.assertEqual(
            nested["LIVE"]["sha256"],
            "b43ac8453b57afb9824788fb51c30332ca6bbad86d84e12ae60dcfd5ecce36f3",
        )
        self.assertEqual(nested["ACK"]["bytes"], 220628)
        self.assertEqual(nested["checkpoint"]["attempts"], 344)
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(provenance["receipt351"]["line_bytes"], 1569)
        self.assertEqual(provenance["ACK343_selector_generation"], 2042)
        self.assertEqual(provenance["ACK351_selector_generation"], 2050)
        projection = provenance["checkpoint_projection"]
        self.assertEqual(projection["attempts"], 352)
        self.assertEqual(projection["bytes"], 633661)
        self.assertEqual(
            projection["sha256"],
            "4ddbe9cdafc1c162c71cc4ac2e7e8b4801005364e680180a761c57572f538cc2",
        )

    def test_next_fallback_is_r383_and_no_process_action_is_authorized(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 383)
        self.assertTrue(policy["same_PID_continues_absent_native_terminal"])
        decision = self.capsule["decision"]
        self.assertFalse(decision["process_action_authorized"])
        self.assertFalse(decision["stop_authorized"])
        self.assertFalse(decision["switch_authorized"])

    def test_full_build_uses_exact_sixteen_path_size_offset_preads(self) -> None:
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
        self.assertEqual(resources["full_regeneration_pread_calls"], 16)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 3265274)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 1333600)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 4598874)
        claims = self.capsule["claim_boundary"]
        self.assertEqual(claims["unique_ACK_sequences_covered"], 352)
        self.assertEqual(claims["nested_parent_ACK_validation_occurrences"], 1728)
        self.assertEqual(claims["current_layer_ACK_validation_occurrences"], 352)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 2080)

    def test_stable_r343_validation_is_independent_of_r351_gate(self) -> None:
        _, _, score_engine, _ = g.load_o1c0191()
        receipt_pins = cast(dict[str, Any], g.R351_EVENT_PINS["receipt"])
        with mock.patch.dict(receipt_pins, {"line_sha256": g.UNSEALABLE}):
            natural = g.validate_stable_r343_sources(score_engine)
        projection = cast(dict[str, Any], natural["checkpoint_projection"])
        self.assertEqual(projection["attempts"], 344)
        scores = cast(dict[str, Any], natural["score_documents"])
        self.assertEqual(scores["block_336_343"]["routing_state"], "GREEN")

    def test_later_checkpoint_attempt_is_excluded_from_projection(self) -> None:
        _, _, score_engine, _ = g.load_o1c0191()
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["attempts"].append({"ignored_after_r351": True})
        modified = json.dumps(checkpoint, sort_keys=True).encode()

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return modified
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            natural = g.validate_natural_r351_sources(score_engine)
        projection = cast(dict[str, Any], natural["checkpoint_projection"])
        self.assertEqual(projection["attempts"], 352)
        self.assertEqual(projection["bytes"], 633661)

    def test_malformed_whole_checkpoint_fails_closed(self) -> None:
        _, _, score_engine, _ = g.load_o1c0191()
        original_regular_bytes = g.regular_bytes

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return b'{"attempts":['
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                g.validate_natural_r351_sources(score_engine)

    def test_duplicate_attempt_index_in_checkpoint_fails_closed(self) -> None:
        _, _, score_engine, _ = g.load_o1c0191()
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
                g.validate_natural_r351_sources(score_engine)

    def test_sealed_capsule_matches_full_regeneration(self) -> None:
        self.assertEqual(
            g.verify_result(self.capsule), g.sha256_bytes(g.RESULT.read_bytes())
        )


if __name__ == "__main__":
    unittest.main()
