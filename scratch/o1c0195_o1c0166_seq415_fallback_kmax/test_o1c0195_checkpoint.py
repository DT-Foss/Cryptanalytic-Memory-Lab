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
        self.assertEqual(capsule["attempt_id"], "O1C-0194")
        self.assertEqual(identity["source_commit"], g.O1C0194_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"], g.O1C0194_DIRECT_PARENT_COMMIT
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0194_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0194_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0194_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0194_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 28_262)
        self.assertEqual(len(generator_raw), 74_996)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0194_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0194_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0194_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0194_GENERATOR, "test parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_missing_parent_pin_fails_before_any_IO(self) -> None:
        with mock.patch.dict(
            g.COMMITTED_O1C0194_PINS,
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
                    "1 committed O1C-0194 parent pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_parent_artifacts()
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(status["state"], "UNSEALABLE_COMMITTED_O1C0194_PINS_MISSING")
        self.assertEqual(status["unresolved_parent_count"], 1)
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_r415_placeholder_fails_before_parent_or_evidence_IO(self) -> None:
        receipt_pins = cast(dict[str, Any], g.R415_EVENT_PINS["receipt"])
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
                    "1 natural r415 event pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_natural_r415_sources(object())
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(
            status["unresolved_r415_event_fields"],
            ["R415_EVENT_PINS.receipt.line_sha256"],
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
            "COMMITTED_PARENT_AND_R415_COEVENT_RESOLVED_READY_TO_SEAL",
        )
        self.assertEqual(status["unresolved_parent_count"], 0)
        self.assertEqual(status["unresolved_r415_event_count"], 0)
        self.assertEqual(status["next_fixed_fallback_sequence"], 447)
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_twenty_two_call_accounting_is_exact(self) -> None:
        contract = g.mapping(g.pread_contract_document(), "test contract")
        full = g.mapping(contract["full_O1C0195_regeneration"], "full contract")
        self.assertEqual(full["calls"], 22)
        self.assertEqual(full["LIVE"], {"calls": 11, "bytes": 5_161_214})
        self.assertEqual(full["ACK"], {"calls": 11, "bytes": 2_108_476})
        self.assertEqual(full["combined_bytes"], 7_269_690)
        calls = g.expected_full_pread_calls()
        self.assertEqual(len(calls), 22)
        self.assertEqual(calls[-2], (g.LIVE.resolve(), 652_900, 0))
        self.assertEqual(calls[-1], (g.ACKS.resolve(), 266_852, 0))
        self.assertEqual(g.FINAL_ACK_VALIDATION_OCCURRENCES, 3_288)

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


class NaturalR415Tests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_fallback_and_strict_new_K_are_coevents_with_neither_sole(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R415_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT",
        )
        events = self.capsule["classification_events"]
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0]["trigger"], "FIXED_FALLBACK_SEQUENCE")
        self.assertFalse(events[0]["sole_sealing_trigger"])
        self.assertTrue(events[0]["new_K_maximum_coevent"])
        self.assertEqual(events[1]["trigger"], "PREDEFINED_STRICT_NEW_K_MAXIMUM_EVENT")
        self.assertFalse(events[1]["sole_sealing_trigger"])
        self.assertTrue(events[1]["fixed_fallback_coevent"])
        self.assertTrue(events[1]["strictly_above_previous_maximum"])
        self.assertFalse(events[1]["terminal_or_SAT_coevent"])
        self.assertFalse(events[1]["core_or_model_coevent"])
        self.assertTrue(events[2]["descriptive_only"])
        self.assertFalse(events[2]["sealing_trigger"])
        decision = self.capsule["decision"]
        self.assertTrue(decision["fixed_fallback_r415_triggered"])
        self.assertTrue(decision["new_K_maximum_r415_triggered"])
        self.assertFalse(decision["fixed_fallback_is_sole_sealing_trigger"])
        self.assertFalse(decision["new_K_maximum_is_sole_sealing_trigger"])
        self.assertTrue(decision["fixed_fallback_and_new_K_are_coevents"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])
        self.assertFalse(decision["public_model_triggered"])

    def test_r407_parent_and_r415_score_chronology_are_exact(self) -> None:
        pinned = self.capsule["pinned_O1C0194"]
        self.assertTrue(pinned["exact_regeneration"])
        self.assertEqual(pinned["source_commit"], g.O1C0194_SOURCE_COMMIT)
        trajectory = self.capsule["trajectory"]
        self.assertEqual(trajectory["parent_new_K_maximum_at_r407"], 2.3888807614847307)
        self.assertEqual(
            trajectory["parent_new_K_maximum_at_r407_squared"]["fraction"],
            "344558569565038392166400/60377358658037515985089",
        )
        score = self.capsule["windows"]["block_408_415"]
        self.assertEqual(len(g.canonical_bytes(score)), 1_222)
        self.assertEqual(
            g.sha256_bytes(g.canonical_bytes(score)),
            "6843d49039a3edeb9d0767e6537c1038b07653d06d6a99197e13ec30122da6a0",
        )
        self.assertEqual(score["relative"]["K"], 2.4132442581270843)
        self.assertEqual(score["relative"]["K_float_hex"], "0x1.34e53016f532bp+1")
        self.assertTrue(score["qualifies"])
        self.assertEqual(score["routing_state"], "GREEN")
        self.assertEqual(
            trajectory["new_K_maximum_at_r415_squared"]["fraction"],
            "711774902629044014609981440/122219388791774615347207253",
        )
        self.assertEqual(
            trajectory["K_squared_delta_from_r407_maximum"]["fraction"],
            "530250664581001450512260448122880/4532190340661712456319739141170501",
        )
        self.assertGreater(
            Fraction(trajectory["new_K_maximum_at_r415_squared"]["fraction"]),
            Fraction(trajectory["parent_new_K_maximum_at_r407_squared"]["fraction"]),
        )
        self.assertEqual(trajectory["resulting_pinned_K_maximum"], g.NEW_K_MAXIMUM)

    def test_nested_parent_and_final_boundaries_are_exact(self) -> None:
        nested = self.capsule["source"]["nested_O1C0194_prefix"]
        self.assertEqual(nested["LIVE"]["bytes"], 640_348)
        self.assertEqual(nested["LIVE"]["lines"], 409)
        self.assertEqual(
            nested["LIVE"]["sha256"],
            "59bdba290f992755358012127d5058a6e3f22b71f581471f4122c082d38de63e",
        )
        self.assertEqual(nested["ACK"]["bytes"], 261_716)
        self.assertEqual(nested["ACK"]["lines"], 408)
        provenance = self.capsule["receipt_and_process_provenance"]
        self.assertEqual(provenance["receipt415"]["line_bytes"], 1_569)
        self.assertEqual(
            provenance["receipt415"]["line_sha256"],
            "bc838bcd8399e56d639b6e0b5d44981f22e512de747591599122f08b5496a6e3",
        )
        self.assertEqual(provenance["ACK415_selector_generation"], 2_114)
        self.assertEqual(
            provenance["ACK_prefix"]["sha256"],
            "d8dbb103e4d02cbbeaa987396b33e8b40c9b9ab0177bc4f9e13df7bf4bee810d",
        )
        projection = provenance["checkpoint_projection"]
        self.assertEqual(projection["attempts"], 416)
        self.assertEqual(projection["bytes"], 749_121)
        self.assertEqual(projection["raw_event_boundary_bytes"], 749_137)
        self.assertEqual(
            projection["sha256"],
            "ab824440b45c3150a90c9f210a9c41c93715120323880ffcdb3500ad71dea511",
        )

    def test_next_fallback_is_r447_and_no_process_action_is_authorized(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 447)
        self.assertTrue(policy["same_PID_continues_absent_native_terminal"])
        self.assertTrue(policy["no_background_process_created"])
        self.assertFalse(policy["PID_or_process_state_changed"])
        decision = self.capsule["decision"]
        self.assertFalse(decision["process_action_authorized"])
        self.assertFalse(decision["stop_authorized"])
        self.assertFalse(decision["switch_authorized"])

    def test_full_build_uses_exact_twenty_two_path_size_offset_preads(self) -> None:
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
        self.assertEqual(resources["full_regeneration_pread_calls"], 22)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 5_161_214)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 2_108_476)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 7_269_690)
        claims = self.capsule["claim_boundary"]
        self.assertEqual(claims["unique_ACK_sequences_covered"], 416)
        self.assertEqual(claims["nested_parent_ACK_validation_occurrences"], 2_872)
        self.assertEqual(claims["current_layer_ACK_validation_occurrences"], 416)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 3_288)

    def test_later_checkpoint_attempt_is_excluded_from_projection(self) -> None:
        _, _, score_engine, _ = g.load_o1c0194()
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["attempts"].append({"ignored_after_r415": True})
        modified = g.canonical_bytes(checkpoint)

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return modified
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            natural = g.validate_natural_r415_sources(score_engine)
        projection = cast(dict[str, Any], natural["checkpoint_projection"])
        self.assertEqual(projection["attempts"], 416)
        self.assertEqual(projection["bytes"], 749_121)

    def test_raw_checkpoint_boundary_rejects_pre_attempt_padding(self) -> None:
        _, _, score_engine, _ = g.load_o1c0194()
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["A_padding_before_attempts"] = ""
        modified = g.canonical_bytes(checkpoint)

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return modified
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            with self.assertRaisesRegex(
                g.CheckpointError, "raw attempt boundary differs"
            ):
                g.validate_natural_r415_sources(score_engine)

    def test_malformed_whole_checkpoint_fails_closed(self) -> None:
        _, _, score_engine, _ = g.load_o1c0194()
        original_regular_bytes = g.regular_bytes

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return b'{"attempts":['
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                g.validate_natural_r415_sources(score_engine)

    def test_duplicate_attempt_index_in_checkpoint_fails_closed(self) -> None:
        _, _, score_engine, _ = g.load_o1c0194()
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
                g.validate_natural_r415_sources(score_engine)

    def test_boolean_cannot_substitute_for_numeric_zero(self) -> None:
        _, _, score_engine, _ = g.load_o1c0194()
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["attempts"][415]["status"] = False
        _, projection = g.checkpoint_projection(checkpoint, 416)
        modified = g.canonical_bytes(checkpoint)
        attempt415 = g.canonical_bytes(checkpoint["attempts"][415]).removesuffix(b"\n")
        raw_boundary = modified.find(attempt415) + len(attempt415)
        projection_pins = cast(dict[str, Any], g.R415_EVENT_PINS["checkpoint"])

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
                    "raw_event_boundary_bytes": raw_boundary,
                },
            ),
            mock.patch.object(g, "regular_bytes", side_effect=substitute),
        ):
            with self.assertRaisesRegex(
                g.CheckpointError, "attempt 415 status is not an integer"
            ):
                g.validate_natural_r415_sources(score_engine)

    def test_sealed_capsule_matches_full_regeneration(self) -> None:
        if not g.RESULT.exists():
            self.skipTest("immutable capsule has not been published yet")
        self.assertEqual(
            g.verify_result(self.capsule), g.sha256_bytes(g.RESULT.read_bytes())
        )


if __name__ == "__main__":
    unittest.main()
