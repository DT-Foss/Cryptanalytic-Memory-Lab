from __future__ import annotations

import json
import os
import tempfile
import unittest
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
        self.assertEqual(capsule["attempt_id"], "O1C-0192")
        self.assertEqual(identity["source_commit"], g.O1C0192_SOURCE_COMMIT)
        self.assertEqual(
            identity["direct_parent_commit"], g.O1C0192_DIRECT_PARENT_COMMIT
        )
        self.assertEqual(
            identity["ancestry_path_to_O1C0183_inclusive"],
            list(g.O1C0192_ANCESTRY),
        )
        self.assertEqual(identity["root_tree"], g.O1C0192_ROOT_TREE)
        self.assertEqual(identity["scratch_tree"], g.O1C0192_SCRATCH_TREE)
        self.assertEqual(identity["capsule_directory_tree"], g.O1C0192_CAPSULE_TREE)
        self.assertEqual(identity["capsule_git_mode"], "100644")
        self.assertEqual(identity["generator_git_mode"], "100644")
        self.assertEqual(len(capsule_raw), 23_503)
        self.assertEqual(len(generator_raw), 67_298)
        self.assertEqual(g.sha256_bytes(capsule_raw), g.O1C0192_CAPSULE_SHA256)
        self.assertEqual(g.sha256_bytes(generator_raw), g.O1C0192_GENERATOR_SHA256)

    def test_parent_payload_mutation_fails_closed(self) -> None:
        capsule = g.regular_bytes(
            g.O1C0192_CAPSULE, "test parent capsule", require_0444=True
        )
        generator = g.regular_bytes(
            g.O1C0192_GENERATOR, "test parent generator", require_0444=False
        )
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule + b"x", generator)
        with self.assertRaises(g.CheckpointError):
            g.validate_parent_git_identity(capsule, generator + b"x")

    def test_missing_parent_pin_fails_before_any_IO(self) -> None:
        with mock.patch.dict(
            g.COMMITTED_O1C0192_PINS,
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
                    "1 committed O1C-0192 parent pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_parent_artifacts()
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(status["state"], "UNSEALABLE_COMMITTED_O1C0192_PINS_MISSING")
        self.assertEqual(status["unresolved_parent_count"], 1)
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_r383_placeholder_fails_before_parent_or_evidence_IO(self) -> None:
        receipt_pins = cast(dict[str, Any], g.R383_EVENT_PINS["receipt"])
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
                    "1 natural r383 event pins unresolved",
                ):
                    g.build_capsule()
                with self.assertRaises(g.UnsealablePlaceholder):
                    g.validate_natural_r383_sources(object())
                self.assertEqual(g.main(["--write"]), 2)
                self.assertEqual(g.main(["--verify"]), 2)
                status = g.status_document()
        self.assertEqual(
            status["unresolved_r383_event_fields"],
            ["R383_EVENT_PINS.receipt.line_sha256"],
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
            "COMMITTED_PARENT_AND_R383_EVENT_RESOLVED_READY_TO_SEAL",
        )
        self.assertEqual(status["unresolved_parent_count"], 0)
        self.assertEqual(status["unresolved_r383_event_count"], 0)
        self.assertEqual(status["stable_horizons_complete"], [359, 367, 375])
        self.assertFalse(status["result_filesystem_state_inspected"])

    def test_eighteen_call_accounting_is_exact(self) -> None:
        contract = g.mapping(g.pread_contract_document(), "test contract")
        full = g.mapping(contract["full_O1C0193_regeneration"], "full contract")
        self.assertEqual(full["calls"], 18)
        self.assertEqual(full["LIVE"], {"calls": 9, "bytes": 3_867_966})
        self.assertEqual(full["ACK"], {"calls": 9, "bytes": 1_579_908})
        self.assertEqual(full["combined_bytes"], 5_447_874)
        calls = g.expected_full_pread_calls()
        self.assertEqual(len(calls), 18)
        self.assertEqual(calls[-2], (g.LIVE.resolve(), 602_692, 0))
        self.assertEqual(calls[-1], (g.ACKS.resolve(), 246_308, 0))
        self.assertEqual(g.FINAL_ACK_VALIDATION_OCCURRENCES, 2_464)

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

    def test_fallback_and_new_K_maximum_coevent_semantics_are_disjoint(self) -> None:
        fallback, fallback_events, routing = g.classification_for_r383(
            new_k_maximum=False,
            adjacent_double_green=True,
            repeat_green=True,
        )
        self.assertEqual(fallback, "IMMUTABLE_ZERO_SCIENCE_R383_FIXED_FALLBACK")
        self.assertEqual(len(fallback_events), 2)
        self.assertTrue(fallback_events[0]["sole_sealing_trigger"])
        self.assertFalse(fallback_events[0]["new_K_maximum_coevent"])
        self.assertEqual(routing, "ADJACENT_DOUBLE_GREEN_BREADCRUMB_DESCRIPTIVE_ONLY")
        self.assertTrue(fallback_events[-1]["descriptive_only"])
        self.assertFalse(fallback_events[-1]["sealing_trigger"])

        coevent, coevent_events, _ = g.classification_for_r383(
            new_k_maximum=True,
            adjacent_double_green=False,
            repeat_green=True,
        )
        self.assertEqual(
            coevent,
            "IMMUTABLE_ZERO_SCIENCE_R383_FIXED_FALLBACK_AND_NEW_K_MAXIMUM_COEVENT",
        )
        self.assertEqual(len(coevent_events), 3)
        self.assertFalse(coevent_events[0]["sole_sealing_trigger"])
        self.assertTrue(coevent_events[0]["new_K_maximum_coevent"])
        self.assertEqual(coevent_events[1]["trigger"], "PREDEFINED_NEW_K_MAXIMUM_EVENT")
        self.assertTrue(coevent_events[1]["fixed_fallback_coevent"])
        self.assertFalse(coevent_events[-1]["sealing_trigger"])


class NaturalR383Tests(unittest.TestCase):
    capsule: dict[str, Any]

    @classmethod
    def setUpClass(cls) -> None:
        cls.capsule = cast(dict[str, Any], g.build_capsule())

    def test_fixed_fallback_is_sole_and_double_GREEN_is_descriptive(self) -> None:
        self.assertEqual(
            self.capsule["classification"],
            "IMMUTABLE_ZERO_SCIENCE_R383_FIXED_FALLBACK",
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
        self.assertTrue(decision["fixed_fallback_r383_triggered"])
        self.assertTrue(decision["fixed_fallback_is_sole_sealing_trigger"])
        self.assertTrue(decision["repeat_GREEN_observed"])
        self.assertTrue(decision["adjacent_double_GREEN_breadcrumb_observed"])
        self.assertFalse(decision["new_K_maximum_r383_triggered"])
        self.assertFalse(decision["terminal_or_SAT_triggered"])
        self.assertFalse(decision["core_or_recovery_triggered"])

    def test_score_chronology_352_360_368_376_is_exact_and_below_maximum(
        self,
    ) -> None:
        windows = self.capsule["windows"]
        expected = {
            "block_352_359": (
                1_206,
                "b502a381b3115ebfb74a77ab0a83a78150d7ecdc4b2ee9413046139fa051dd26",
                2.279219065291073,
                "0x1.23bd7348ec23fp+1",
            ),
            "block_360_367": (
                1_221,
                "ff67563e04a3a2bac7e47cb1e03bea3ba9ff744a57b7c514ae0bdaf9fc3b452e",
                2.1083270002180887,
                "0x1.0ddda8bd9af0ep+1",
            ),
            "block_368_375": (
                1_203,
                "8d2139a95c8312a8ffd33c4e2ec1a90af9a8c231197aaf1b2e1856322b652ca2",
                2.2787972339597613,
                "0x1.23afa0b509459p+1",
            ),
            "block_376_383": (
                1_144,
                "f37abc1fa576d29b1f957a35fa2c506bd04d80afadf1f363565c954c561a4808",
                2.2875246023047517,
                "0x1.24cd9b2dd8df5p+1",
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
        score376 = windows["block_376_383"]
        self.assertEqual(
            score376["relative"]["K_squared"]["fraction"],
            "21350852577126030/4080220886509387",
        )
        trajectory = self.capsule["trajectory"]
        self.assertFalse(trajectory["new_K_maximum_at_r383"])
        self.assertEqual(
            trajectory["block_376_383_K_squared_delta_from_previous_maximum"][
                "fraction"
            ],
            "-259288564735465664031794910/624551303303308947946620461",
        )
        self.assertEqual(trajectory["resulting_pinned_K_maximum"], g.PINNED_K_MAXIMUM)

    def test_nested_horizons_and_final_boundaries_are_exact(self) -> None:
        nested = self.capsule["source"]["nested_horizons"]
        expected = {
            "359": (
                565_033,
                230_900,
                648_098,
                "d222eb84b84c2d69158f761f6879ca9e63022cfd38a5646c67cc4ff9d7bba2a9",
                2_058,
            ),
            "367": (
                577_585,
                236_036,
                662_528,
                "0db3a94021fb229099b6b2d5bac73b0075b61edd7326f2c07a99447e63113e37",
                2_066,
            ),
            "375": (
                590_140,
                241_172,
                676_965,
                "bcda6b10f901ba459cd0b6ea9b7b34414a54d5c4b9c4eaad245dc5fec0a8e716",
                2_074,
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
        self.assertEqual(provenance["receipt383"]["line_bytes"], 1_569)
        self.assertEqual(
            provenance["receipt383"]["line_sha256"],
            "b901dc16d08c33713ec9387eb9e63e0328962fe1df476bec73cd48e194ffe9b2",
        )
        self.assertEqual(provenance["ACK383_selector_generation"], 2_082)
        self.assertEqual(
            provenance["ACK_prefix"]["sha256"],
            "3f02380985d1a38aa2a0cc67f724af46668172f486c4f0e13073f52ca08cb1b2",
        )
        projection = provenance["checkpoint_projection"]
        self.assertEqual(projection["attempts"], 384)
        self.assertEqual(projection["bytes"], 691_395)
        self.assertEqual(
            projection["sha256"],
            "4937fcf4014da8429a580027ffc6bc8b98f06b958b86d539eb416fd8a0b3c061",
        )

    def test_next_fallback_is_r415_and_no_process_action_is_authorized(self) -> None:
        policy = self.capsule["next_sparse_observation"]
        self.assertEqual(policy["fixed_fallback_sequence"], 415)
        self.assertTrue(policy["same_PID_continues_absent_native_terminal"])
        self.assertTrue(policy["no_background_process_created"])
        self.assertFalse(policy["PID_or_process_state_changed"])
        decision = self.capsule["decision"]
        self.assertFalse(decision["process_action_authorized"])
        self.assertFalse(decision["stop_authorized"])
        self.assertFalse(decision["switch_authorized"])

    def test_full_build_uses_exact_eighteen_path_size_offset_preads(self) -> None:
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
        self.assertEqual(resources["full_regeneration_pread_calls"], 18)
        self.assertEqual(resources["full_regeneration_LIVE_bytes"], 3_867_966)
        self.assertEqual(resources["full_regeneration_ACK_bytes"], 1_579_908)
        self.assertEqual(resources["full_regeneration_combined_pread_bytes"], 5_447_874)
        claims = self.capsule["claim_boundary"]
        self.assertEqual(claims["unique_ACK_sequences_covered"], 384)
        self.assertEqual(claims["nested_parent_ACK_validation_occurrences"], 2_080)
        self.assertEqual(claims["current_layer_ACK_validation_occurrences"], 384)
        self.assertEqual(claims["full_regeneration_ACK_validation_occurrences"], 2_464)

    def test_stable_r375_validation_is_independent_of_r383_gate(self) -> None:
        _, _, score_engine, _ = g.load_o1c0192()
        receipt_pins = cast(dict[str, Any], g.R383_EVENT_PINS["receipt"])
        with mock.patch.dict(receipt_pins, {"line_sha256": g.UNSEALABLE}):
            natural = g.validate_stable_r375_sources(score_engine)
        projection = cast(dict[str, Any], natural["checkpoint_projection"])
        self.assertEqual(projection["attempts"], 376)
        self.assertEqual(projection["bytes"], 676_965)
        scores = cast(dict[str, Any], natural["score_documents"])
        self.assertEqual(scores["block_368_375"]["routing_state"], "GREEN")

    def test_later_checkpoint_attempt_is_excluded_from_projection(self) -> None:
        _, _, score_engine, _ = g.load_o1c0192()
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["attempts"].append({"ignored_after_r383": True})
        modified = json.dumps(checkpoint, sort_keys=True).encode()

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return modified
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            natural = g.validate_natural_r383_sources(score_engine)
        projection = cast(dict[str, Any], natural["checkpoint_projection"])
        self.assertEqual(projection["attempts"], 384)
        self.assertEqual(projection["bytes"], 691_395)

    def test_malformed_whole_checkpoint_fails_closed(self) -> None:
        _, _, score_engine, _ = g.load_o1c0192()
        original_regular_bytes = g.regular_bytes

        def substitute(path: Path, label: str, *, require_0444: bool) -> bytes:
            if path == g.CHECKPOINT:
                return b'{"attempts":['
            return original_regular_bytes(path, label, require_0444=require_0444)

        with mock.patch.object(g, "regular_bytes", side_effect=substitute):
            with self.assertRaisesRegex(g.CheckpointError, "strict JSON"):
                g.validate_natural_r383_sources(score_engine)

    def test_duplicate_attempt_index_in_checkpoint_fails_closed(self) -> None:
        _, _, score_engine, _ = g.load_o1c0192()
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
                g.validate_natural_r383_sources(score_engine)

    def test_boolean_cannot_substitute_for_numeric_zero(self) -> None:
        _, _, score_engine, _ = g.load_o1c0192()
        original_regular_bytes = g.regular_bytes
        checkpoint = json.loads(
            original_regular_bytes(g.CHECKPOINT, "test checkpoint", require_0444=True)
        )
        checkpoint["attempts"][383]["status"] = False
        _, projection = g.checkpoint_projection(checkpoint, 384)
        modified = json.dumps(checkpoint, sort_keys=True).encode()
        projection_pins = cast(dict[str, Any], g.R383_EVENT_PINS["checkpoint"])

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
                g.CheckpointError, "attempt 383 status is not an integer"
            ):
                g.validate_natural_r383_sources(score_engine)

    def test_sealed_capsule_matches_full_regeneration(self) -> None:
        if not g.RESULT.exists():
            self.skipTest("immutable capsule has not been published yet")
        self.assertEqual(
            g.verify_result(self.capsule), g.sha256_bytes(g.RESULT.read_bytes())
        )


if __name__ == "__main__":
    unittest.main()
