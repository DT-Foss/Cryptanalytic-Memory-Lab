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


class ParentGateAndPublicationTests(unittest.TestCase):
    def test_committed_parent_commit_tree_blob_SHA_and_payload_are_exact(self) -> None:
        with mock.patch.object(
            g.os,
            "pread",
            side_effect=AssertionError("artifact pinning must not pread evidence"),
        ):
            capsule, capsule_raw, generator_raw, _, identity = (
                g.validate_parent_artifacts()
            )
        self.assertEqual(capsule["attempt_id"], "O1C-0193")
        self.assertEqual(identity["source_commit"], g.O1C0193_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"], g.O1C0193_DIRECT_PARENT_COMMIT
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0193_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0193_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0193_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0193_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 29_426)
        self.assertEqual(len(generator_raw), 75_471)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0193_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0193_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0193_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0193_GENERATOR, "test parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_missing_parent_pin_fails_before_any_IO(self) -> None:
        with mock.patch.dict(
            g.COMMITTED_O1C0193_PINS,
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
                    "1 committed O1C-0193 parent pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_parent_artifacts()
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(status["state"], "UNSEALABLE_COMMITTED_O1C0193_PINS_MISSING")
        self.assertEqual(status["unresolved_parent_count"], 1)
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_r407_placeholder_fails_before_parent_or_evidence_IO(self) -> None:
        receipt_pins = cast(dict[str, Any], g.R407_EVENT_PINS["receipt"])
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
                    "1 natural r407 event pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_natural_r407_sources(object())
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(
            status["unresolved_r407_event_fields"],
            ["R407_EVENT_PINS.receipt.line_sha256"],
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
            "COMMITTED_PARENT_AND_R407_EVENT_RESOLVED_READY_TO_SEAL",
        )
        self.assertEqual(status["unresolved_parent_count"], 0)
        self.assertEqual(status["unresolved_r407_event_count"], 0)
        self.assertEqual(status["stable_horizons_complete"], [391, 399])
        self.assertEqual(status["retained_fixed_fallback_sequence"], 415)
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_twenty_call_accounting_is_exact(self) -> None:
        contract = g.mapping(g.pread_contract_document(), "test contract")
        full = g.mapping(contract["full_O1C0194_regeneration"], "full contract")
        self.assertEqual(full["calls"], 20)
        self.assertEqual(full["LIVE"], {"calls": 10, "bytes": 4_508_314})
        self.assertEqual(full["ACK"], {"calls": 10, "bytes": 1_841_624})
        self.assertEqual(full["combined_bytes"], 6_349_938)
        calls = g.expected_full_pread_calls()
        self.assertEqual(len(calls), 20)
        self.assertEqual(calls[-2], (g.LIVE.resolve(), 640_348, 0))
        self.assertEqual(calls[-1], (g.ACKS.resolve(), 261_716, 0))
        self.assertEqual(g.FINAL_ACK_VALIDATION_OCCURRENCES, 2_872)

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


class NaturalR407Tests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_strict_new_K_is_sole_trigger_without_coevents(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R407_PREDEFINED_NEW_K_MAXIMUM_EVENT",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 2)
        event = events[0]
        self.assertEqual(event["trigger"], "PREDEFINED_STRICT_NEW_K_MAXIMUM_EVENT")
        self.assertTrue(event["sole_sealing_trigger"])
        self.assertTrue(event["strictly_above_previous_maximum"])
        self.assertFalse(event["fixed_fallback_coevent"])
        self.assertFalse(event["terminal_or_SAT_coevent"])
        self.assertFalse(event["core_or_model_coevent"])
        self.assertTrue(events[1]["descriptive_only"])
        self.assertFalse(events[1]["sealing_trigger"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["new_K_maximum_r407_triggered"])
        self.assertTrue(decision["new_K_maximum_is_sole_sealing_trigger"])
        self.assertFalse(decision["fixed_fallback_r407_triggered"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])
        self.assertFalse(decision["public_model_triggered"])

    def test_score_chronology_384_392_400_is_exact_and_strict_only_at_r407(
        self,
    ) -> None:
        windows = self.capsule["windows"]
        expected = {
            "block_384_391": (
                1_220,
                "4184c5805d13609c8e6879a75432ad84f9e346e4b7c2891c5a5b29433caca0cf",
                2.3646125710450447,
                "0x1.2eab9fee2caa3p+1",
            ),
            "block_392_399": (
                1_158,
                "1602c87cf4ae61e6ad6b74c6fee87bbb8241c45f3bec19059be78c5bffceffcf",
                2.3356921261642576,
                "0x1.2af7f5a7b3398p+1",
            ),
            "block_400_407": (
                1_198,
                "81aee282397c5e0ae913ed69980805384a2bae2cd58fe59699923388f193ab29",
                2.3888807614847307,
                "0x1.31c6d8444f6c6p+1",
            ),
        }
        for block, (size, digest, k_value, k_hex) in expected.items():
            with self.subTest(block=block):
                score = windows[block]
                self.assertEqual(len(g.canonical_bytes(score)), size)
                self.assertEqual(g.sha256_bytes(g.canonical_bytes(score)), digest)
                self.assertEqual(score["relative"]["K"], k_value)
                self.assertEqual(score["relative"]["K_float_hex"], k_hex)
                self.assertEqual(score["routing_state"], "GREEN")
                self.assertTrue(score["qualifies"])
        trajectory = self.capsule["trajectory"]
        self.assertEqual(trajectory["earlier_new_K_maximum_starts_since_r383"], [])
        self.assertEqual(trajectory["sole_new_K_maximum_window"], "400..407")
        self.assertEqual(trajectory["new_K_maximum_at_r407"], g.NEW_K_MAXIMUM)
        self.assertEqual(
            trajectory["new_K_maximum_at_r407_squared"]["fraction"],
            "344558569565038392166400/60377358658037515985089",
        )
        self.assertEqual(
            trajectory["K_squared_delta_from_previous_maximum"]["fraction"],
            "132689877505475494613957273600/2255758436445580976681394143911",
        )
        self.assertGreater(
            Fraction(trajectory["new_K_maximum_at_r407_squared"]["fraction"]),
            g.PINNED_K_MAXIMUM_SQUARED,
        )

    def test_nested_r391_r399_and_final_boundaries_are_exact(self) -> None:
        nested = self.capsule["source"]["nested_horizons"]
        expected = {
            "391": (
                615_244,
                251_444,
                705_828,
                "617daec89e317a04e444304082cc129354b7042923615b1fe96f4b33d5831bf5",
                2_090,
            ),
            "399": (
                627_796,
                256_580,
                720_257,
                "894d01f8d5207d08b719bebfb14fda032e1daa83783c12a9ef2273b7b060f50f",
                2_098,
            ),
        }
        for horizon, (live, ack, projection, digest, generation) in expected.items():
            with self.subTest(horizon=horizon):
                boundary = nested[horizon]
                self.assertEqual(boundary["LIVE"]["bytes"], live)
                self.assertEqual(boundary["ACK"]["bytes"], ack)
                self.assertEqual(boundary["checkpoint"]["bytes"], projection)
                self.assertEqual(boundary["checkpoint"]["sha256"], digest)
                self.assertEqual(boundary["ACK_selector_generation"], generation)
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(provenance["receipt407"]["line_bytes"], 1_569)
        self.assertEqual(
            provenance["receipt407"]["line_sha256"],
            "bdafa8a7f93b6d119d3269589df08f1d512b715263e270bfa48e98b8958bcd1f",
        )
        self.assertEqual(provenance["ACK407_selector_generation"], 2_106)
        self.assertEqual(
            provenance["ACK_prefix"]["sha256"],
            "4fad6f69d6eb0eef44921ab2749ec6a690e3d314fea676f8ca770cf5431e9636",
        )
        projection = provenance["checkpoint_projection"]
        self.assertEqual(projection["attempts"], 408)
        self.assertEqual(projection["bytes"], 734_690)
        self.assertEqual(projection["raw_event_boundary_bytes"], 734_706)
        self.assertEqual(
            projection["sha256"],
            "2de895be6b0744b07294426dcf883746dd251451b635a836039f6e10d66c0da5",
        )

    def test_r415_fallback_is_retained_and_no_process_action_is_authorized(
        self,
    ) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 415)
        self.assertTrue(policy["fallback_not_reset_by_r407_maximum"])
        self.assertEqual(policy["next_fixed_fallback_after_r415"], 447)
        self.assertTrue(policy["same_PID_continues_absent_native_terminal"])
        self.assertTrue(policy["no_background_process_created"])
        self.assertFalse(policy["PID_or_process_state_changed"])
        decision = self.capsule["decision"]
        self.assertFalse(decision["process_action_authorized"])
        self.assertFalse(decision["stop_authorized"])
        self.assertFalse(decision["switch_authorized"])

    def test_full_build_uses_exact_twenty_path_size_offset_preads(self) -> None:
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
        self.assertEqual(resources["full_regeneration_pread_calls"], 20)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 4_508_314)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 1_841_624)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 6_349_938)
        claims = self.capsule["claim_boundary"]
        self.assertEqual(claims["unique_ACK_sequences_covered"], 408)
        self.assertEqual(claims["nested_parent_ACK_validation_occurrences"], 2_464)
        self.assertEqual(claims["current_layer_ACK_validation_occurrences"], 408)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 2_872)

    def test_stable_r399_validation_is_independent_of_r407_gate(self) -> None:
        _, _, score_engine, _ = g.load_o1c0193()
        receipt_pins = cast(dict[str, Any], g.R407_EVENT_PINS["receipt"])
        with mock.patch.dict(receipt_pins, {"line_sha256": g.UNSEALABLE}):
            natural = g.validate_stable_r399_sources(score_engine)
        projection = cast(dict[str, Any], natural["checkpoint_projection"])
        self.assertEqual(projection["attempts"], 400)
        self.assertEqual(projection["bytes"], 720_257)
        scores = cast(dict[str, Any], natural["score_documents"])
        self.assertEqual(scores["block_392_399"]["routing_state"], "GREEN")

    def test_later_checkpoint_attempt_is_excluded_from_projection(self) -> None:
        _, _, score_engine, _ = g.load_o1c0193()
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["attempts"].append({"ignored_after_r407": True})
        modified = json.dumps(checkpoint, sort_keys=True).encode()

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return modified
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            natural = g.validate_natural_r407_sources(score_engine)
        projection = cast(dict[str, Any], natural["checkpoint_projection"])
        self.assertEqual(projection["attempts"], 408)
        self.assertEqual(projection["bytes"], 734_690)

    def test_malformed_whole_checkpoint_fails_closed(self) -> None:
        _, _, score_engine, _ = g.load_o1c0193()
        original_regular_bytes = g.regular_bytes

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return b'{"attempts":['
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                g.validate_natural_r407_sources(score_engine)

    def test_duplicate_attempt_index_in_checkpoint_fails_closed(self) -> None:
        _, _, score_engine, _ = g.load_o1c0193()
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
                g.validate_natural_r407_sources(score_engine)

    def test_boolean_cannot_substitute_for_numeric_zero(self) -> None:
        _, _, score_engine, _ = g.load_o1c0193()
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["attempts"][407]["status"] = False
        _, projection = g.checkpoint_projection(checkpoint, 408)
        modified = json.dumps(checkpoint, sort_keys=True).encode()
        projection_pins = cast(dict[str, Any], g.R407_EVENT_PINS["checkpoint"])

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return modified
            return original_regular_bytes(path, label, require_0444=require_0444)

        with (
            mock.patch.dict(
                projection_pins,
                {
                    "projection_bytes": len(projection),
                    "projection_sha256": g.sha256_bytes(projection),
                },
            ),
            mock.patch.object(g, "regular_bytes", side_effect=substitute),
        ):
            with self.assertRaisesRegex(
                g.CheckpointError, "attempt 407 status is not an integer"
            ):
                g.validate_natural_r407_sources(score_engine)

    def test_sealed_capsule_matches_full_regeneration(self) -> None:
        if not g.RESULT.exists():
            self.skipTest("immutable capsule has not been published yet")
        self.assertEqual(
            g.verify_result(self.capsule), g.sha256_bytes(g.RESULT.read_bytes())
        )


if __name__ == "__main__":
    unittest.main()
